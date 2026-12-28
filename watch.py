"""Background scans for cron: the same scans as the tools, then new alerts go out.

    */10 * * * * /path/to/.venv/bin/python /path/to/watch.py --env ~/.config/sentinel/watch.env

The env file holds the MCP server's settings (SENTINEL_PORT, WATCH_SSIDS, ...) as
KEY=VALUE lines, plus these, all optional:

  WATCH_NAMES           Ask Bluetooth devices for their names (transmits). Default 1
  WATCH_ZIGBEE_MINUTES  Run scan_zigbee at most this often. Default 60, 0 = never
  WATCH_RADIO_HEALTH_MINUTES  Passive per-channel health sample cadence. Default 60, 0 = never
  WATCH_ATTACKS         Run scan_attacks every time (deauth floods, karma APs). Default 1
  TELEGRAM_ENV_FILE     File with a TELEGRAM_BOT_TOKEN=... line
  TELEGRAM_CHAT_ID      Where Telegram alerts go
  ALERT_COMMAND         Also run "ALERT_COMMAND <title> <text>" for each alert
  STATUS_FILE           Write a JSON summary here after each run, for dashboards

Alerts are sent as plain text: names in them are chosen by strangers.
"""

import argparse
import asyncio
import contextlib
import fcntl
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from history import History

NAME = "Sentinel"  # the C5 firmware; shown as the title of every alert
DOWN_AFTER_RUNS = 3  # say the C5 is down after this many failed runs in a row
GIVE_UP_SECONDS = 86400  # stop retrying an alert nobody could be told about


def unquote(value):
    """Remove one pair of matching quotes around the whole value, nothing else."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def load_env(path):
    for line in Path(path).expanduser().read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), unquote(value.strip()))


def telegram_token(path):
    for line in Path(path).expanduser().read_text().splitlines():
        if line.startswith("TELEGRAM_BOT_TOKEN="):
            return unquote(line.split("=", 1)[1].strip())
    return None


def post(url, fields):
    data = urllib.parse.urlencode(fields).encode()
    with urllib.request.urlopen(url, data, timeout=20) as reply:
        return json.load(reply).get("ok", False)


def send_telegram(text):
    """Plain text, no formatting: the alert holds names chosen by strangers."""
    env_file, chat = os.environ.get("TELEGRAM_ENV_FILE"), os.environ.get("TELEGRAM_CHAT_ID")
    if not env_file or not chat:
        return None  # not configured
    try:
        token = telegram_token(env_file)
        return bool(token) and post(f"https://api.telegram.org/bot{token}/sendMessage",
                                    {"chat_id": chat, "text": text, "disable_web_page_preview": "true"})
    except Exception as err:  # never print the URL: it holds the token
        print(f"telegram: failed ({type(err).__name__})", file=sys.stderr)
        return False


def run_command(title, text):
    command = os.environ.get("ALERT_COMMAND")
    if not command:
        return None
    try:
        return subprocess.run([*shlex.split(command), title, text], timeout=30,
                              stdout=subprocess.DEVNULL).returncode == 0
    except Exception as err:
        print(f"alert command: failed ({type(err).__name__})", file=sys.stderr)
        return False


def notify(title, text):
    """True if at least one configured channel took it, or none is configured."""
    results = [r for r in (send_telegram(f"{title}\n{text}"), run_command(title, text)) if r is not None]
    return not results or any(results)


class State:
    def __init__(self, path):
        self.path = path
        self.data = {"sent_id": None, "failed_runs": 0, "down_sent": False}
        if path.exists():
            self.data.update(json.loads(path.read_text()))

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1))
        os.replace(tmp, self.path)


def write_status(path, report):
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(report, indent=1))
    os.chmod(tmp, 0o640)
    os.replace(tmp, path)


async def scans(server, zigbee_due, names, attacks=True, radio_due=False, store=None):
    """Runs the scans. Returns (failed scans with the reason, how many ran)."""
    jobs = [("scan_wifi", lambda: server.scan_wifi(seconds=12, limit=5)),
            ("scan_bluetooth", lambda: server.scan_bluetooth(seconds=12, limit=5, names=names)),
            ("scan_stations", lambda: server.scan_stations(seconds=20, limit=5))]
    if attacks:
        jobs.append(("scan_attacks", lambda: server.scan_attacks(seconds=20, limit=5)))
    if zigbee_due:
        jobs.append(("scan_zigbee", lambda: server.scan_zigbee(seconds=16, limit=5)))
    if radio_due:
        jobs.append(("analyze_channels", lambda: server.analyze_channels("both", 2)))
    errors = {}
    for name, job in jobs:
        try:
            result = await job()
            if name == "analyze_channels" and store is not None:
                # Scan methods write their own History instances. Reload before
                # adding this sample so this save cannot erase earlier scan data.
                store = History(store.path)
                store.update_radio_health(result.get("channels", []))
        except Exception as err:
            errors[name] = str(err)[:200]
    return errors, len(jobs)


def zigbee_due(store, minutes):
    if minutes <= 0:
        return False
    last = store.data["counts"].get("zigbee", {}).get("last_seen", 0)
    return time.time() - last >= minutes * 60 - 60  # a minute early: cron runs drift


def radio_health_due(store, minutes):
    if minutes <= 0:
        return False
    samples = store.data.get("radio_health", {})
    if not isinstance(samples, dict):
        return True
    last = max((row.get("last_seen", 0) for row in samples.values()
                if isinstance(row, dict) and isinstance(row.get("last_seen"), (int, float))
                and not isinstance(row.get("last_seen"), bool)), default=0)
    return time.time() - last >= minutes * 60 - 60


def send_alerts(store, state):
    """Send alerts recorded since the last run. On the first run, only note where we are."""
    alerts = sorted(((int(k), a) for k, a in store.data["alerts"].items()), key=lambda x: x[0])
    if state.data["sent_id"] is None:
        state.data["sent_id"] = alerts[-1][0] if alerts else 0
        return 0
    sent = 0
    for alert_id, alert in alerts:
        if alert_id <= state.data["sent_id"]:
            continue
        if notify(f"{NAME} alert", f"{alert['time']} {alert['text']}"):
            sent += 1
        elif time.time() - alert["last_seen"] < GIVE_UP_SECONDS:
            break  # nobody could be told; try again next run, in order
        state.data["sent_id"] = alert_id
    return sent


def health(state, errors, total):
    """Tell the user once when the C5 stops answering, and once when it is back."""
    if len(errors) == total:
        state.data["failed_runs"] += 1
        if state.data["failed_runs"] >= DOWN_AFTER_RUNS and not state.data["down_sent"]:
            reason = next(iter(errors.values()))
            if notify(f"{NAME}: C5 not answering", f"{DOWN_AFTER_RUNS} background scans in a row failed: {reason}"):
                state.data["down_sent"] = True
    else:
        if state.data["down_sent"] and notify(f"{NAME}: C5 back", "Background scans work again."):
            state.data["down_sent"] = False
        if not state.data["down_sent"]:
            state.data["failed_runs"] = 0


async def run():
    import server  # after load_env: it reads its settings at import

    server.STATE.mkdir(parents=True, exist_ok=True)
    with open(server.STATE / "watch.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("previous run still going; skipped")
            return 0
        names = os.environ.get("WATCH_NAMES", "1") not in ("0", "false", "no")
        store = History(server.STATE / "history.json")
        due = zigbee_due(store, int(os.environ.get("WATCH_ZIGBEE_MINUTES", "60")))
        radio_due = radio_health_due(store, int(os.environ.get("WATCH_RADIO_HEALTH_MINUTES", "60")))
        attacks = os.environ.get("WATCH_ATTACKS", "1") not in ("0", "false", "no")
        errors, total = await scans(server, due, names, attacks, radio_due, store)
        try:
            c5 = await server.c5_status()
        except Exception as err:
            c5 = {"reachable": False, "detail": str(err)[:200]}
        store = History(server.STATE / "history.json")
        state = State(server.STATE / "watch.json")
        sent = send_alerts(store, state)
        health(state, errors, total)
        state.save()
        if os.environ.get("STATUS_FILE"):
            write_status(os.environ["STATUS_FILE"], {
                "updated": int(time.time()),
                "ok": not errors,
                "errors": errors,
                "c5": c5,
                "counts": store.summary(),
                "neighbours": store.neighbour_summary(),
                "alerts": store.recent_alerts(),
                "c5_down": state.data["down_sent"],
            })
        print(f"{time.strftime('%F %T')} scans ok={total - len(errors)} failed={len(errors)} "
              f"alerts sent={sent}" + (f" errors={errors}" if errors else ""))
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--env", help="KEY=VALUE settings file")
    args = parser.parse_args()
    if args.env:
        load_env(args.env)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    with contextlib.suppress(KeyboardInterrupt):
        return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
