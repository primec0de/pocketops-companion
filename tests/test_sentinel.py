"""Runs the USB client and the tools against a simulated C5 on a pseudo-terminal."""

import asyncio
import json
import os
import sys
import threading
import tty
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sentinel
import server
from biscuit import Biscuit
from mcp.server.mcpserver.exceptions import ToolError

AP = "08:33:ed:86:62:28"
STATUS = {"fw": "c5-sentinel", "version": "0.3.0", "uptime_ms": 61000}
RESULTS = {
    "scan_wifi": ("ap", [
        {"bssid": "aa:aa:aa:aa:aa:01", "ssid_hex": "", "channel": 149, "rssi": -70, "auth": "OPEN"},
        {"bssid": AP, "ssid_hex": "486f6d650a1b5b6dff", "channel": 1, "rssi": -8, "auth": "WPA2_PSK"}]),
    "scan_ble": ("ble", [
        {"addr": "01:02:03:04:05:06", "random": True, "name_hex": "", "rssi": -70, "company": 76},
        {"addr": "01:02:03:04:05:07", "random": False, "name_hex": "546167", "rssi": -50, "company": None}]),
    "scan_stations": ("sta", [
        {"bssid": AP, "client": "5c:60:ba:8c:a0:30", "channel": 1, "rssi": None, "frames": 3},
        {"bssid": AP, "client": "4e:03:aa:25:5d:28", "channel": 1, "rssi": -60, "frames": 9}]),
    "analyze_channels": ("chan", [
        {"channel": 1, "ms": 2000, "frames": 300, "rssi": -8, "source": AP},
        {"channel": 48, "ms": 3000, "frames": 0, "rssi": None, "source": None}]),
}


class FakeC5:
    def __init__(self, dropped=0, ignore=0):
        self.host, self.device = os.openpty()
        tty.setraw(self.device)
        self.port = os.ttyname(self.device)
        self.requests, self.dropped, self.ignore = [], dropped, ignore
        threading.Thread(target=self.run, daemon=True).start()

    def send(self, msg):
        os.write(self.host, json.dumps(msg).encode() + b"\n")

    def run(self):
        for line in os.fdopen(os.dup(self.host), "rb", buffering=0):
            req = json.loads(line)
            self.requests.append(req)
            if self.ignore:  # still starting up
                self.ignore -= 1
                os.write(self.host, b"ESP-ROM:esp32c5\r\n{broken\n")
                continue
            head = {"v": 1, "id": req["id"]}
            if req["cmd"] == "status":
                self.send({**head, "ok": True, "type": "status", "data": STATUS})
            elif req["cmd"] in RESULTS:
                kind, items = RESULTS[req["cmd"]]
                self.send({"v": 1, "id": 99999, "type": kind, "data": {"stale": True}})
                for item in items:
                    self.send({**head, "type": kind, "data": item})
                self.send({**head, "ok": True, "type": "done",
                           "data": {"count": len(items), "dropped": self.dropped}})
            else:
                self.send({**head, "ok": False, "err": "unknown_cmd"})


@pytest.fixture
def use(monkeypatch, tmp_path):
    def setup(**options):
        fake = FakeC5(**options)
        monkeypatch.setattr(server, "C5", sentinel.Sentinel(fake.port))
        monkeypatch.setattr(server, "STATE", tmp_path)
        monkeypatch.setattr(server, "WATCHED", {"Home[m\ufffd"})
        return fake
    return setup


def call(tool, *args, **kwargs):
    return asyncio.run(tool(*args, **kwargs))


def test_status(use):
    use()
    assert call(server.c5_status) == {
        "reachable": True, "name": "c5-sentinel", "version": "0.3.0", "uptime_seconds": 61}


def test_waits_for_startup(use):
    use(ignore=2)
    assert call(server.c5_status)["reachable"]


def test_wifi_then_stations_and_channels(use):
    fake = use()
    wifi = call(server.scan_wifi, 5)
    assert wifi["total"] == 2 and wifi["changes"]["first_scan"] and "incomplete" not in wifi
    assert wifi["strongest"][0] == {  # control characters removed, bad byte replaced
        "ssid": "Home[m\ufffd", "bssid": AP, "band": "2.4GHz", "channel": 1, "rssi": -8,
        "security": "WPA2_PSK"}
    assert wifi["strongest"][1]["ssid"] == "" and wifi["strongest"][1]["band"] == "5GHz"
    assert fake.requests[-1]["seconds"] == 5

    stations = call(server.scan_stations)
    (home,) = stations["your_networks"]
    assert home["client_count"] == 2
    assert [(c["mac"], c["rssi"], c["randomized"]) for c in home["clients"]] == [
        ("4e:03:aa:25:5d:28", -60, True), ("5c:60:ba:8c:a0:30", None, False)]

    channels = call(server.analyze_channels, "both", 3)
    assert channels["quietest"] == {"2.4GHz": 1, "5GHz": 48}
    assert channels["channels"][0]["packets_per_second"] == 150.0
    assert channels["channels"][0]["strongest_source"] == "Home[m\ufffd"
    assert channels["channels"][1]["strongest_source"] == ""
    assert "band" not in fake.requests[-1]
    call(server.analyze_channels, "5GHz", 2)
    assert fake.requests[-1]["band"] == "5GHz"


def test_bluetooth(use):
    fake = use()
    found = call(server.scan_bluetooth)
    assert [(d["name"], d["maker"], d["randomized"]) for d in found["strongest"]] == [
        ("Tag", "", False), ("", "Apple", True)]
    assert fake.requests[-1]["names"] is True
    call(server.scan_bluetooth, names=False)
    assert fake.requests[-1]["names"] is False


def test_incomplete_is_reported(use):
    use(dropped=3)
    assert "3" in call(server.scan_wifi)["incomplete"]


def test_refusal_and_missing_port(use, monkeypatch):
    fake = use()
    with pytest.raises(sentinel.SentinelError, match="unknown_cmd"):
        sentinel.talk(fake.port, "deauth", 2)
    monkeypatch.setattr(sentinel.open_port.__wrapped__, "__defaults__", (0,))
    monkeypatch.setattr(server, "C5", sentinel.Sentinel("/dev/does-not-exist"))
    status = call(server.c5_status)
    assert not status["reachable"] and "not on USB" in status["detail"]
    with pytest.raises(ToolError, match="not on USB"):
        call(server.scan_wifi)


def test_biscuit_needs_an_address(use, monkeypatch):
    use()
    monkeypatch.setattr(server, "C5", Biscuit(""))
    assert "BISCUIT_ADDRESS" in call(server.c5_status)["detail"]
