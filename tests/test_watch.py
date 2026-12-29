"""The background watcher, against the simulated C5 from test_sentinel."""

import asyncio
import json
import os

import pytest

import history
import server
import watch
from test_sentinel import AP, RESULTS, FakeC5, sentinel


@pytest.fixture
def setup(monkeypatch, tmp_path):
    fake = FakeC5()
    monkeypatch.setattr(server, "C5", sentinel.Sentinel(fake.port))
    monkeypatch.setattr(server, "STATE", tmp_path)
    monkeypatch.setattr(server, "WATCHED", {"Home[m\ufffd"})
    sent = []
    monkeypatch.setattr(watch, "send_telegram", lambda text: sent.append(text) or True)
    monkeypatch.setattr(watch, "run_command", lambda title, text: None)
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "out" / "status.json"))
    monkeypatch.setenv("WATCH_ZIGBEE_MINUTES", "60")
    monkeypatch.setenv("WATCH_RADIO_HEALTH_MINUTES", "0")
    monkeypatch.setenv("WATCH_ATTACKS", "0")  # attack alerts have their own test below
    return fake, sent, tmp_path


def run():
    return asyncio.run(watch.run())


def impostor(monkeypatch):
    kind, aps = RESULTS["scan_wifi"]
    monkeypatch.setitem(RESULTS, "scan_wifi", (kind, aps + [{**aps[1], "bssid": "de:ad:be:ef:00:01", "rssi": -30}]))


def test_first_run_then_alert_once(setup, monkeypatch):
    fake, sent, tmp = setup
    run()
    assert sent == []  # the first run only learns what is around
    assert [r["cmd"] for r in fake.requests] == ["scan_wifi", "scan_ble", "scan_stations", "scan_zigbee"]
    assert fake.requests[1]["names"] is True
    status = json.loads((tmp / "out" / "status.json").read_text())
    assert status["ok"] and status["counts"]["wifi"] == 2 and status["counts"]["zigbee"] == 1
    assert oct((tmp / "out" / "status.json").stat().st_mode)[-3:] == "640"

    impostor(monkeypatch)
    fake.requests.clear()
    run()
    assert "scan_zigbee" not in [r["cmd"] for r in fake.requests], "zigbee runs hourly"
    (text,) = sent
    assert text.startswith("Sentinel alert\n") and "new access point using a watched name" in text
    assert "de:ad:be:ef:00:01" in text
    assert [a["text"] for a in shown(fake)][-1].startswith("Home[m?")

    run()
    assert len(sent) == 1, "each alert is sent once"


def shown(fake):
    return [r for r in fake.shown if r["cmd"] == "show_alert"]


def test_retry_when_nobody_was_told(setup, monkeypatch):
    fake, sent, tmp = setup
    run()
    impostor(monkeypatch)
    monkeypatch.setattr(watch, "send_telegram", lambda text: False)
    run()
    assert json.loads((tmp / "watch.json").read_text())["sent_id"] == 0
    monkeypatch.setattr(watch, "send_telegram", lambda text: sent.append(text) or True)
    run()
    assert len(sent) == 1


def test_radio_health_schedule_and_c5_diagnostics(setup, monkeypatch):
    fake, sent, tmp = setup
    monkeypatch.setenv("WATCH_RADIO_HEALTH_MINUTES", "60")
    run()
    commands = [r["cmd"] for r in fake.requests]
    assert commands[-1] == "analyze_channels"
    radio_request = fake.requests[-1]
    assert radio_request["seconds"] == 2 and "band" not in radio_request
    history_data = json.loads((tmp / "history.json").read_text())
    radio = history_data["radio_health"]
    assert any(r["channel"] == 1 and r["packets_per_second"] == 150.0 for r in radio.values())
    # The radio sample must merge with, not overwrite, this run's other history.
    assert history_data["wifi"]
    assert history_data["bluetooth"]
    assert history_data["bluetooth_addresses"]
    assert history_data["clients"]
    assert history_data["counts"]["wifi"]["count"] == 2
    status = json.loads((tmp / "out" / "status.json").read_text())
    assert status["c5"]["reachable"] and status["c5"]["free_heap"] == 52312
    assert status["c5"]["reset"] == 1 and status["c5"]["idf"] == "v5.5.7"
    assert status["c5"]["name"] == "c5-sentinel" and status["c5"]["version"] == "0.3.0"
    assert status["c5"]["uptime_seconds"] == 61


def test_radio_health_not_due_skips_channel_scan(setup, monkeypatch):
    fake, _, tmp = setup
    history.History(tmp / "history.json").update_radio_health([
        {"band": "2.4GHz", "channel": 1, "packets_per_second": 8.0}
    ])
    monkeypatch.setenv("WATCH_RADIO_HEALTH_MINUTES", "60")
    run()
    assert all(r["cmd"] != "analyze_channels" for r in fake.requests)


def test_c5_down_and_back(setup, monkeypatch):
    fake, sent, tmp = setup
    run()
    monkeypatch.setattr(sentinel.open_port.__wrapped__, "__defaults__", (0,))
    monkeypatch.setattr(server, "C5", sentinel.Sentinel("/dev/does-not-exist"))
    for _ in range(watch.DOWN_AFTER_RUNS + 2):
        run()
    (down,) = sent
    assert down.startswith("Sentinel: C5 not answering") and "not on USB" in down
    status = json.loads((tmp / "out" / "status.json").read_text())
    assert status["c5"]["reachable"] is False and "not on USB" in status["c5"]["detail"]
    assert not status["ok"] and status["c5_down"] and "scan_wifi" in status["errors"]

    monkeypatch.setattr(server, "C5", sentinel.Sentinel(fake.port))
    run()
    run()
    assert sent[1:] == ["Sentinel: C5 back\nBackground scans work again."]


def test_c5_status_exception_does_not_hide_scan_health(setup, monkeypatch):
    fake, _, tmp = setup
    async def fail_status():
        raise ValueError("malformed status reply")
    monkeypatch.setattr(server, "c5_status", fail_status)
    run()
    status = json.loads((tmp / "out" / "status.json").read_text())
    assert status["ok"] is True
    assert status["c5"]["reachable"] is False
    assert "malformed status reply" in status["c5"]["detail"]
    assert "c5_status" not in status["errors"]


def test_listen_only_option(setup, monkeypatch):
    fake, sent, tmp = setup
    monkeypatch.setenv("WATCH_NAMES", "0")
    run()
    assert fake.requests[1]["cmd"] == "scan_ble" and fake.requests[1]["names"] is False


def test_skips_when_already_running(setup, capsys):
    fake, sent, tmp = setup
    import fcntl
    with open(tmp / "watch.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run()
    assert fake.requests == [] and "skipped" in capsys.readouterr().out


def test_notify_channels(monkeypatch):
    monkeypatch.setattr(watch, "send_telegram", lambda text: None)
    monkeypatch.setattr(watch, "run_command", lambda title, text: None)
    assert watch.notify("t", "x"), "nothing configured counts as done"
    monkeypatch.setattr(watch, "run_command", lambda title, text: False)
    assert not watch.notify("t", "x")
    monkeypatch.setattr(watch, "send_telegram", lambda text: True)
    assert watch.notify("t", "x")


def test_alert_command_gets_text_as_one_argument(monkeypatch, tmp_path):
    out = tmp_path / "args.json"
    script = tmp_path / "cmd.py"
    script.write_text(f"import json, sys; json.dump(sys.argv[1:], open({str(out)!r}, \"w\"))")
    monkeypatch.setenv("ALERT_COMMAND", f"python3 {script}")
    assert watch.run_command("Sentinel alert", "$(reboot); `x` && rm -rf ~")
    assert json.loads(out.read_text()) == ["Sentinel alert", "$(reboot); `x` && rm -rf ~"]


def test_telegram_is_plain_text(monkeypatch, tmp_path):
    env = tmp_path / ".env"
    env.write_text("OTHER=1\nTELEGRAM_BOT_TOKEN=\"123:abc\"\n")
    monkeypatch.setenv("TELEGRAM_ENV_FILE", str(env))
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "42")
    calls = []
    monkeypatch.setattr(watch, "post", lambda url, fields: calls.append((url, fields)) or True)
    assert watch.send_telegram("<b>x</b>")
    ((url, fields),) = calls
    assert url.endswith("/bot123:abc/sendMessage") and fields["chat_id"] == "42"
    assert fields["text"] == "<b>x</b>" and "parse_mode" not in fields


def test_load_env(monkeypatch, tmp_path):
    monkeypatch.delenv("WATCH_X", raising=False)
    f = tmp_path / "w.env"
    monkeypatch.delenv("WATCH_Y", raising=False)
    f.write_text("# comment\nWATCH_X=\"a,b\"\n\nWATCH_Y=python3 -c \"print(1)\"\n")
    watch.load_env(f)
    assert os.environ["WATCH_X"] == "a,b"
    assert os.environ["WATCH_Y"] == 'python3 -c "print(1)"', "quotes inside a value are kept"


def test_attack_scan_runs_and_alerts(setup, monkeypatch):
    _, sent, tmp = setup
    run()  # first run: notes where the alert list is, sends nothing
    monkeypatch.setenv("WATCH_ATTACKS", "1")
    run()
    texts = [s for s in sent if "Deauth attack" in s or "Karma" in s or "Fake access point" in s]
    assert texts, sent
    log = json.loads((tmp / "out" / "status.json").read_text())
    assert log["ok"] and not log["errors"]
