"""USB client for a dongle running C5 Sentinel firmware (tdongle-sentinel, protocol v1).

One JSON object per line each way. Names arrive as hex because strangers choose them.
"""

import asyncio
import contextlib
import errno
import fcntl
import itertools
import json
import os
import re
import select
import termios
import time
import tty

from biscuit import CHANNELS, BiscuitError, clean
from trackers import recognise

# Bluetooth SIG company numbers worth naming when a device gives no name.
COMPANIES = {6: "Microsoft", 76: "Apple", 117: "Samsung", 135: "Garmin", 224: "Google"}

MAX_LINE = 4096
ids = itertools.count(1)


class SentinelError(BiscuitError):
    """A problem worth showing to the user as is."""


@contextlib.contextmanager
def open_port(path, wait=5):
    """Open the serial port raw, for us alone. Retries: it vanishes while the C5 restarts."""
    deadline = time.monotonic() + wait
    while True:
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            break
        except OSError as err:
            if err.errno not in (errno.ENOENT, errno.ENODEV, errno.ENXIO, errno.EBUSY, errno.EIO):
                raise SentinelError(f"Cannot open the C5's USB port: {err.strerror}.") from err
            if time.monotonic() > deadline:
                raise SentinelError(
                    "The C5 is not on USB, or another program is using it. Check that it is "
                    "plugged in and running Sentinel firmware.") from err
            time.sleep(0.25)
    try:
        fcntl.ioctl(fd, termios.TIOCEXCL)
        tty.setraw(fd)
        # Keep the control lines steady on close; dropping them can restart the C5.
        attrs = termios.tcgetattr(fd)
        attrs[2] &= ~termios.HUPCL
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)
        yield fd
    finally:
        with contextlib.suppress(OSError):
            fcntl.ioctl(fd, termios.TIOCNXCL)
        os.close(fd)


def write_all(fd, data, deadline):
    while data:
        if not select.select([], [fd], [], max(0, deadline - time.monotonic()))[1]:
            raise SentinelError("The C5 is not accepting data over USB.")
        data = data[os.write(fd, data):]


def ask(fd, buffer, cmd, timeout, **fields):
    """Send one request. Returns (list of result data, data of the final line)."""
    number = next(ids)
    deadline = time.monotonic() + timeout
    request = {"v": 1, "id": number, "cmd": cmd, **fields}
    write_all(fd, json.dumps(request).encode() + b"\n", deadline)
    results = []
    while True:
        while (end := buffer.find(b"\n")) >= 0:
            line = bytes(buffer[:end])
            del buffer[:end + 1]
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # boot text, or half a line
            if not isinstance(msg, dict) or msg.get("id") != number:
                continue
            if msg.get("ok") is False:
                raise SentinelError(f"The C5 refused {cmd}: {clean(str(msg.get('err')))}.")
            if msg.get("ok"):
                return results, msg["data"]
            results.append(msg["data"])
        if len(buffer) > MAX_LINE:
            buffer.clear()
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise SentinelError(f"The C5 did not finish {cmd} in time.")
        chunk = os.read(fd, 4096)
        if not chunk:
            raise SentinelError("The C5 disconnected from USB.")
        buffer.extend(chunk)


def talk(path, cmd=None, timeout=0, **fields):
    """Wait until the firmware answers, then run cmd. Returns (results, final data)."""
    try:
        with open_port(path) as fd:
            buffer = bytearray()
            for attempt in range(6):  # it may be starting up
                try:
                    status = ask(fd, buffer, "status", 1)
                    break
                except SentinelError:
                    if attempt == 5:
                        raise SentinelError("The C5 is on USB but does not answer. Is it "
                                            "running Sentinel firmware?") from None
            return ask(fd, buffer, cmd, timeout, **fields) if cmd else status
    except OSError as err:
        raise SentinelError(f"The USB connection to the C5 failed: {err.strerror}.") from err


def show(path, summary, alerts):
    """Put counts and alerts on the screen. Returns False if the firmware has no screen."""
    try:
        with open_port(path) as fd:
            buffer = bytearray()
            for attempt in range(6):
                try:
                    _, status = ask(fd, buffer, "status", 1)
                    break
                except SentinelError:
                    if attempt == 5:
                        raise
            if "show_summary" not in status.get("caps", []):
                return False
            ask(fd, buffer, "show_summary", 2, **summary)
            for alert in alerts:
                ask(fd, buffer, "show_alert", 2, **alert)
            return True
    except OSError as err:
        raise SentinelError(f"The USB connection to the C5 failed: {err.strerror}.") from err


def name_of(text):
    return clean(bytes.fromhex(text).decode("utf-8", "replace"))


def band_of(channel):
    return "5GHz" if channel >= 32 else "2.4GHz"


class Sentinel:
    """Same methods as biscuit.Biscuit. Each scan returns (results, how many were left out)."""

    def __init__(self, port):
        self.port = port

    async def _run(self, cmd, timeout, **fields):
        results, end = await asyncio.to_thread(talk, self.port, cmd, timeout, **fields)
        return results, end["dropped"]

    async def show(self, summary, alerts):
        return await asyncio.to_thread(show, self.port, summary, alerts)

    async def status(self):
        """Return the complete small diagnostic status reported by the C5."""
        _, data = await asyncio.to_thread(talk, self.port)
        uptime_ms = data.get("uptime_ms")
        if not isinstance(uptime_ms, int) or isinstance(uptime_ms, bool) or uptime_ms < 0:
            uptime_ms = None
        reset = data.get("reset")
        if not isinstance(reset, int) or isinstance(reset, bool) or reset < 0:
            reset = None
        free_heap = data.get("free_heap")
        if not isinstance(free_heap, int) or isinstance(free_heap, bool) or free_heap < 0:
            free_heap = None
        # The C5's own kick switch. Absent on firmware before 0.10.0, and absent
        # is NOT the same as off: None means "this firmware cannot say".
        kick = data.get("kick")
        if not isinstance(kick, bool):
            kick = None
        return {
            "name": clean(data.get("fw", "")),
            "version": clean(data.get("version", "")),
            "idf": clean(data.get("idf", "")),
            "reset": reset,
            "uptime_seconds": uptime_ms // 1000 if uptime_ms is not None else None,
            "uptime_ms": uptime_ms,
            "free_heap": free_heap,
            "kick": kick,
            "caps": [clean(c, 40) for c in data.get("caps", []) if isinstance(c, str)]
                    if isinstance(data.get("caps"), list) else [],
        }

    async def wifi(self, seconds):
        found, dropped = await self._run("scan_wifi", seconds + 15, seconds=seconds)
        aps = [{"ssid": name_of(a["ssid_hex"]), "bssid": a["bssid"], "band": band_of(a["channel"]),
                "channel": a["channel"], "rssi": a["rssi"], "security": a["auth"]} for a in found]
        return sorted(aps, key=lambda a: -a["rssi"]), dropped

    async def bluetooth(self, seconds, names):
        found, dropped = await self._run("scan_ble", seconds + 10, seconds=seconds, names=names)
        devices = []
        for d in found:
            maker, service = bytes.fromhex(d["maker_hex"]), bytes.fromhex(d["service_hex"])
            devices.append({
                "name": name_of(d["name_hex"]), "mac": d["addr"], "rssi": d["rssi"], "type": "BLE",
                "maker": COMPANIES.get(int.from_bytes(maker[:2], "little"), "") if maker else "",
                "randomized": d["random"], "tracker": recognise(maker, service)})
        return sorted(devices, key=lambda d: -d["rssi"]), dropped

    async def stations(self, seconds, known, channels=()):
        only = {"channels": sorted(channels)[:8]} if channels else {}
        found, dropped = await self._run("scan_stations", seconds + 10, seconds=seconds, **only)
        nets = {}
        for s in found:
            net = nets.setdefault(s["bssid"], {
                "ssid": clean(known.get(s["bssid"], "")), "bssid": s["bssid"],
                "channel": s["channel"], "clients": []})
            net["clients"].append({
                "mac": s["client"],
                "rssi": s["rssi"],  # None: only the access point's side was heard
                "randomized": bool(int(s["client"][:2], 16) & 2),
            })
        for net in nets.values():
            net["clients"].sort(key=lambda c: -999 if c["rssi"] is None else c["rssi"], reverse=True)
            net["client_count"] = len(net["clients"])
        return sorted(nets.values(), key=lambda n: (-n["client_count"], n["bssid"])), dropped

    async def ble_read(self, address, random_addr=False):
        """One read-only GATT connection: Device Name and Model Number only."""
        address = str(address).lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", address):
            raise ValueError("addr must be aa:bb:cc:dd:ee:ff")
        try:
            found, _ = await self._run("ble_read", 20, addr=address, random=bool(random_addr))
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("ble_read needs Sentinel firmware 0.8.0 or later on the C5.") from None
            raise
        return found[0] if found else {"addr": address, "ok": False, "found": False}

    async def probe(self, channels=()):
        """Active probe scan. Returns ((aps, karma, canary_name), dropped)."""
        only = {"channels": sorted(channels)[:8]} if channels else {}
        try:
            found, dropped = await self._run("scan_probe", 120, **only)
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("scan_probe needs Sentinel firmware 0.8.0 or later on the C5.") from None
            raise
        aps, karma, canary = [], [], ""
        for d in found:
            if "ssid_hex" in d:
                aps.append({"bssid": d["bssid"], "ssid": name_of(d["ssid_hex"]), "channel": d["channel"],
                            "band": band_of(d["channel"]), "rssi": d["rssi"], "security": d["auth"]})
            elif "bssid" in d and "channel" in d:
                karma.append({"bssid": d["bssid"], "channel": d["channel"], "rssi": d["rssi"]})
            elif "canary" in d:
                canary = d["canary"]
        return (aps, karma, canary), dropped

    async def learn_hidden(self, seconds, channels=()):
        """Learn hidden network names from directed probe requests, without transmitting."""
        only = {"channels": sorted(channels)[:8]} if channels else {}
        try:
            found, dropped = await self._run("learn_hidden", seconds + 10, seconds=seconds, **only)
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("Hidden-name learning needs Sentinel firmware 0.7.0 or later on the C5.") from None
            raise
        return ([{"bssid": d["bssid"], "ssid": name_of(d["ssid_hex"]), "channel": d["channel"],
                  "band": band_of(d["channel"]), "rssi": d["rssi"]} for d in found], dropped)

    async def deauth_test(self, frames):
        """Send a few directed deauth frames to one of the user's own access points.
        The firmware's allowlist decides the target; this only supplies a frame count."""
        try:
            found, _ = await self._run("test_deauth", 20, frames=frames)
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("The defensive deauth test needs Sentinel firmware 0.7.0 or later on the C5.") from None
            raise
        return found

    async def pmf_test(self, address, frames):
        """Client-targeted 802.11w test: the firmware allowlist decides everything."""
        try:
            found, _ = await self._run("test_pmf", 30, addr=address, frames=frames)
        except SentinelError as err:
            text = str(err)
            if "unknown_cmd" in text:
                raise SentinelError("The 802.11w test needs Sentinel firmware 0.9.0 or later on the C5.") from None
            if "kick_disabled" in text:
                raise SentinelError("Kicking is switched OFF on the C5, and this test disconnects a real "
                                    "device, so it is behind the same switch. Turn on the C5's menu item "
                                    "\"Kick devices\" before asking again.") from None
            raise
        return found

    async def kick_client(self, target, frames):
        """Disconnect ONE of the approved own devices by kicking it off its own
        access point. The firmware owns every decision that matters: whether
        `target` is an approved device, which address and channel the frame uses,
        and whether kicking is switched on at all. This supplies only the target
        name/MAC and a frame count."""
        try:
            found, _ = await self._run("test_pmf", 30, addr=target, frames=frames)
        except SentinelError as err:
            text = str(err)
            if "unknown_cmd" in text:
                raise SentinelError("Kicking a client needs Sentinel firmware 0.10.0 or later on the C5.") from None
            if "kick_disabled" in text:
                raise SentinelError("Kicking is switched OFF on the C5. Turn on the device's own menu item "
                                    "\"Kick devices\" (hold: menu, press: next, hold: toggle) and try again.") from None
            if "target_not_approved" in text:
                raise SentinelError(f"{clean(str(target), 40)!r} is not one of the devices approved for "
                                    "kicking in the C5's firmware allowlist.") from None
            raise
        return found

    async def calibrate(self, frames):
        """Inject known deauth frames at our own AP, then count what our own
        receiver heard. The firmware allowlist decides the target."""
        try:
            found, _ = await self._run("test_calibrate", 30, frames=frames)
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("Calibration needs Sentinel firmware 0.8.1 or later on the C5.") from None
            raise
        return found

    async def attacks(self, seconds, known, channels=()):
        """Deauth/disassoc senders and access points announcing several names. channels:
        the ones to stay on (the user's networks), or empty for every channel."""
        only = {"channels": sorted(channels)[:8]} if channels else {}
        try:
            found, dropped = await self._run("scan_attacks", seconds + 10, seconds=seconds, **only)
        except SentinelError as err:
            if "unknown_cmd" in str(err):
                raise SentinelError("Attack detection needs Sentinel firmware 0.6.1 or later on the C5.") from None
            raise
        kicks, multis = [], []
        for d in found:
            if "ssids_hex" in d:
                multis.append({"bssid": d["bssid"], "ssids": [name_of(h) for h in d["ssids_hex"]],
                               "names_total": d["names_total"], "beacons": d["beacons"],
                               "probe_responses": d["probe_responses"], "channel": d["channel"],
                               "band": band_of(d["channel"]), "rssi": d["rssi"]})
            elif "source" in d:
                kicks.append({"bssid": d["bssid"], "ssid": clean(known.get(d["bssid"], "")), "source": d["source"],
                              "kind": d["kind"], "frames": d["frames"], "broadcast": d["broadcast"],
                              "protected": d["protected"], "reason": d["reason"], "channel": d["channel"],
                              "band": band_of(d["channel"]), "rssi": d["rssi"]})
        kicks.sort(key=lambda k: -k["frames"])
        multis.sort(key=lambda m: -m["names_total"])
        return (kicks, multis), dropped

    async def zigbee(self, seconds):
        found, dropped = await self._run("scan_zigbee", seconds + 10, seconds=seconds)
        return sorted(found, key=lambda n: -n["rssi"]), dropped

    async def channels(self, band, seconds, known):
        only = {} if band == "both" else {"band": band}
        count = sum(len(c) for b, c in CHANNELS.items() if band in (b, "both"))
        found, dropped = await self._run("analyze_channels", count * (seconds + 1) + 10,
                                         seconds=seconds, **only)
        return [{
            "channel": c["channel"],
            "band": band_of(c["channel"]),
            "packets_per_second": round(c["frames"] * 1000 / c["ms"], 1),
            "strongest_rssi": c["rssi"],
            "strongest_source": clean(known.get(c["source"], "")) or c["source"] or "",
        } for c in found], dropped
