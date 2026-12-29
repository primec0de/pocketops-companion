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
import history
import sentinel
import server
import trackers
from biscuit import Biscuit
from mcp.server.mcpserver.exceptions import ToolError

AP = "08:33:ed:86:62:28"
SCREEN = ["show_summary", "show_alert", "clear_alerts"]
STATUS = {"fw": "c5-sentinel", "version": "0.3.0", "idf": "v5.5.7", "reset": 1,
          "uptime_ms": 61000, "free_heap": 52312, "kick": True,
          "caps": ["scan_wifi", "scan_ble", "scan_stations", "analyze_channels", "scan_zigbee", *SCREEN,
                   "scan_attacks", "test_deauth", "learn_hidden", "ble_read", "scan_probe",
                   "test_calibrate", "test_pmf"]}
RESULTS = {
    "scan_wifi": ("ap", [
        {"bssid": "aa:aa:aa:aa:aa:01", "ssid_hex": "", "channel": 149, "rssi": -70, "auth": "OPEN"},
        {"bssid": AP, "ssid_hex": "486f6d650a1b5b6dff", "channel": 1, "rssi": -8, "auth": "WPA2_PSK"}]),
    "scan_ble": ("ble", [
        {"addr": "01:02:03:04:05:06", "random": True, "name_hex": "", "rssi": -70,
         "maker_hex": "4c00121910", "service_hex": ""},
        {"addr": "01:02:03:04:05:07", "random": False, "name_hex": "546167", "rssi": -50,
         "maker_hex": "", "service_hex": "edfe"}]),
    "scan_stations": ("sta", [
        {"bssid": AP, "client": "5c:60:ba:8c:a0:30", "channel": 1, "rssi": None, "frames": 3},
        {"bssid": AP, "client": "4e:03:aa:25:5d:28", "channel": 1, "rssi": -60, "frames": 9}]),
    "analyze_channels": ("chan", [
        {"channel": 1, "ms": 2000, "frames": 300, "rssi": -8, "source": AP},
        {"channel": 48, "ms": 3000, "frames": 0, "rssi": None, "source": None}]),
    "scan_zigbee": ("net", [
        {"pan": "0x1a2b", "channel": 15, "rssi": -70, "frames": 12, "kind": "zigbee"}]),
    "learn_hidden": ("hidden", [
        {"bssid": "aa:aa:aa:aa:aa:01", "ssid_hex": "48696464656e", "channel": 149, "rssi": -70}]),
    "test_deauth": ("test_deauth", [{"sent": 3, "failed": 0, "acked": 3}]),
    "test_calibrate": ("test_deauth", [{"sent": 6, "failed": 0, "acked": 6, "heard": 2}]),
    "test_pmf": ("test_deauth", [{"sent": 1, "failed": 0, "acked": 1, "sa_query": 1,
                                  "channel": 149, "ap": "08:33:ed:86:62:27"}]),
    "ble_read": ("ble_read", [{"addr": "01:02:03:04:05:06", "random": True, "ok": True, "found": True,
                               "name": "Govee", "model": "H619D"}]),
    "scan_probe": ("ap", [
        {"bssid": AP, "ssid_hex": "486f6d650a1b5b6dff", "channel": 1, "rssi": -8, "auth": "WPA2_PSK"},
        {"bssid": "02:aa:bb:cc:dd:ee", "ssid_hex": "486f6d650a1b5b6dff", "channel": 11, "rssi": -62, "auth": "OPEN"},
        {"bssid": "02:77:77:77:77:77", "ssid_hex": "536f6d654e6574776f726b", "channel": 6, "rssi": -88, "auth": "WPA2_PSK"}], [
        {"bssid": "02:66:66:66:66:66", "channel": 149, "rssi": -70}], ["px7f3a"]),
    "scan_attacks": ("kick", [
        {"bssid": AP, "source": "de:ad:be:ef:00:01", "kind": "deauth", "frames": 120, "broadcast": 118,
         "protected": 0, "reason": 7, "channel": 1, "rssi": -41},
        {"bssid": AP, "source": AP, "kind": "disassoc", "frames": 2, "broadcast": 0, "protected": 0,
         "reason": 8, "channel": 1, "rssi": -9},
        {"bssid": "02:11:22:33:44:55", "ssids_hex": ["486f6d650a1b5b6dff", "436166652057694669"],
         "names_total": 2, "beacons": 1, "probe_responses": 30, "channel": 6, "rssi": -50},
        {"bssid": "02:66:66:66:66:66", "ssids_hex": ["61", "62", "63", "64"], "names_total": 9,
         "beacons": 0, "probe_responses": 40, "channel": 11, "rssi": -60},
        {"bssid": "02:77:77:77:77:77", "ssids_hex": ["4775657374", "4d61696e"], "names_total": 2,
         "beacons": 50, "probe_responses": 2, "channel": 36, "rssi": -70}]),
}


class FakeC5:
    def __init__(self, dropped=0, ignore=0, screen=True, errors=None, status=None):
        self.host, self.device = os.openpty()
        tty.setraw(self.device)
        self.port = os.ttyname(self.device)
        self.requests, self.dropped, self.ignore = [], dropped, ignore
        self.screen, self.shown = screen, []
        self.errors = errors or {}  # cmd -> the err code the firmware would answer with
        self.status = dict(status) if isinstance(status, dict) else dict(STATUS)
        threading.Thread(target=self.run, daemon=True).start()

    def send(self, msg):
        os.write(self.host, json.dumps(msg).encode() + b"\n")

    def run(self):
        for line in os.fdopen(os.dup(self.host), "rb", buffering=0):
            req = json.loads(line)
            if req["cmd"] not in SCREEN and req["cmd"] != "status":
                self.requests.append(req)  # scans only, so tests can read the last one
            if self.ignore:  # still starting up
                self.ignore -= 1
                os.write(self.host, b"ESP-ROM:esp32c5\r\n{broken\n")
                continue
            head = {"v": 1, "id": req["id"]}
            if req["cmd"] in self.errors:
                self.send({**head, "ok": False, "err": self.errors[req["cmd"]]})
            elif req["cmd"] == "status":
                caps = self.status["caps"] if self.screen else self.status["caps"][:5]
                self.send({**head, "ok": True, "type": "status", "data": {**self.status, "caps": caps}})
            elif req["cmd"] in RESULTS:
                kind, items, *extra = RESULTS[req["cmd"]]
                self.send({"v": 1, "id": 99999, "type": kind, "data": {"stale": True}})
                for item in items:
                    self.send({**head, "type": kind, "data": item})
                for extra_group in extra:
                    for item in extra_group:
                        self.send({**head, "type": "probe_info" if isinstance(item, str) else "karma",
                                   "data": {"canary": item} if isinstance(item, str) else item})
                self.send({**head, "ok": True, "type": "done",
                           "data": {"count": len(items), "dropped": self.dropped}})
            elif req["cmd"] in SCREEN and self.screen:
                self.shown.append(req)
                self.send({**head, "ok": True, "type": "shown", "data": {}})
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
    status = call(server.c5_status)
    assert status["reachable"] and status["name"] == "c5-sentinel"
    assert status["version"] == "0.3.0" and status["idf"] == "v5.5.7"
    assert status["reset"] == 1 and status["free_heap"] == 52312
    assert status["uptime_seconds"] == 61 and "scan_wifi" in status["caps"]


def test_status_rejects_malformed_numeric_fields(monkeypatch):
    monkeypatch.setattr(sentinel, "talk", lambda *a, **k: ([], {
        "fw": "c5-sentinel", "version": "0.9.0", "idf": "v5.5.7",
        "reset": "bad", "uptime_ms": -1, "free_heap": True, "caps": ["scan_wifi", 7],
    }))
    status = asyncio.run(sentinel.Sentinel("unused").status())
    assert status["reset"] is None
    assert status["uptime_seconds"] is None and status["uptime_ms"] is None
    assert status["free_heap"] is None
    assert status["caps"] == ["scan_wifi"]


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


def test_trackers(use, monkeypatch):
    use()
    first = call(server.scan_bluetooth)
    assert [(d["mac"], d["tracker"]) for d in first["trackers"]] == [
        ("01:02:03:04:05:07", {"kind": "Tile", "away_from_owner": None}),
        ("01:02:03:04:05:06", {"kind": "AirTag", "away_from_owner": True})]
    assert first["lingering_trackers"] == []
    monkeypatch.setattr(server, "TRACKER_MIN_RSSI", -80)  # the simulated tags are at -70
    now = history.time.time()
    monkeypatch.setattr(history.time, "time", lambda: now + 3700)
    assert call(server.scan_bluetooth)["lingering_trackers"] == [], "two scans are not enough"
    monkeypatch.setattr(history.time, "time", lambda: now + 7400)
    (tag,) = call(server.scan_bluetooth)["lingering_trackers"]
    assert tag["tracker"]["kind"] == "AirTag" and tag["minutes_nearby"] == 123 and tag["scans"] == 3
    monkeypatch.setattr(history.time, "time", lambda: now + 9000)
    assert call(server.scan_bluetooth)["lingering_trackers"] == [], "reported once"


def tag(mac, rssi, away=True):
    return {"mac": mac, "rssi": rssi, "tracker": {"kind": "AirTag", "away_from_owner": away}}


@pytest.mark.parametrize("rssi, away, scans, gap, want", [
    (-50, True, 3, 1800, True),     # three scans, an hour apart overall
    (-61, True, 3, 1800, False),    # next door
    (-50, False, 3, 1800, False),   # its owner is near
    (-50, True, 2, 3600, False),    # too few scans
    (-50, True, 3, 1000, False),    # under an hour
])
def test_lingering_rules(tmp_path, monkeypatch, rssi, away, scans, gap, want):
    store, now = history.History(tmp_path / "h.json"), 1_000_000
    found = []
    for i in range(scans):
        monkeypatch.setattr(history.time, "time", lambda i=i: now + i * gap)
        found = store.update_trackers([tag("aa:bb:cc:dd:ee:ff", rssi, away)])
    assert bool(found) == want


def test_lingering_threshold_can_be_changed(tmp_path, monkeypatch):
    store = history.History(tmp_path / "h.json")
    for i in range(3):
        monkeypatch.setattr(history.time, "time", lambda i=i: 1_000_000 + i * 1800)
        found = store.update_trackers([tag("aa:bb:cc:dd:ee:ff", -70)], min_rssi=-75)
    assert len(found) == 1


@pytest.mark.parametrize("maker, service, want", [
    ("4c00120210", "", ("AirTag", False)),
    ("4c00121920", "", ("Find My tag (other brand)", True)),
    ("4c00100510", "", None),        # an iPhone's ordinary message
    ("4c0012", "", None),
    ("7500", "5afd01", ("Samsung SmartTag", None)),
    ("", "aafe41", ("Google Find Hub tag", True)),
    ("", "aafe40", ("Google Find Hub tag", False)),
    ("", "aafe10", None),            # Eddystone web beacon
    ("", "b2fc0101", ("Tracker (shared standard)", False)),
    ("", "b2fc0100", ("Tracker (shared standard)", True)),
    ("", "b2fc", ("Tracker (shared standard)", None)),
])
def test_recognise(maker, service, want):
    got = trackers.recognise(bytes.fromhex(maker), bytes.fromhex(service))
    assert got == (want and {"kind": want[0], "away_from_owner": want[1]})


def test_wifi_devices(use, monkeypatch, tmp_path):
    use()
    router, names = tmp_path / "router.json", tmp_path / "names.json"
    quiet = {"mac": "AA:00:00:00:00:01", "ip": "10.0.0.9", "name": "quiet"}
    router.write_text(json.dumps({
        "dhcp_leases": [{"mac": "5C:60:BA:8C:A0:30", "ip": "192.168.0.216", "name": "HP8CA030"}, quiet],
        "neighbors": [{"mac": "4e:03:aa:25:5d:28", "ip": "fe80::1"}, {"mac": "5c:60:ba:8c:a0:30", "ip": "192.168.0.216"}]}))
    names.write_text(json.dumps({"192.168.0.216": "HP printer"}))
    monkeypatch.setattr(server, "ROUTER_DEVICES", str(router))
    monkeypatch.setattr(server, "DEVICE_NAMES", str(names))
    call(server.scan_wifi, 5)

    first = call(server.scan_stations)
    assert first["first_scan"] and first["new_clients"] == []
    assert [(c["name"], c["ip"], c["in_router_list"]) for c in first["your_networks"][0]["clients"]] == [
        ("", "", False), ("HP printer", "192.168.0.216", True)]

    kind, before = RESULTS["scan_stations"]
    extra = [{"bssid": AP, "client": m, "channel": 1, "rssi": -40, "frames": 1}
             for m in ("aa:00:00:00:00:01", "aa:00:00:00:00:02")]
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + extra))
    again = call(server.scan_stations)
    assert [(c["mac"], c["ssid"]) for c in again["new_clients"]] == [("aa:00:00:00:00:02", "Home[m\ufffd")]
    assert call(server.scan_stations)["new_clients"] == []


def test_known_devices(use, monkeypatch, tmp_path):
    use()
    own = tmp_path / "known.json"
    own.write_text(json.dumps({"AA-00-00-00-00-02": "Living room TV", "not a mac": "x", "aa:00:00:00:00:03": ""}))
    monkeypatch.setattr(server, "KNOWN_DEVICES", str(own))
    call(server.scan_wifi, 5)
    call(server.scan_stations)
    kind, before = RESULTS["scan_stations"]
    extra = [{"bssid": AP, "client": m, "channel": 1, "rssi": -40, "frames": 1}
             for m in ("aa:00:00:00:00:02", "aa:00:00:00:00:03", "aa:00:00:00:00:04")]
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + extra))
    found = call(server.scan_stations)
    assert [c["mac"] for c in found["new_clients"]] == ["aa:00:00:00:00:04"]
    clients = {c["mac"]: c for c in found["your_networks"][0]["clients"]}
    assert clients["aa:00:00:00:00:02"]["name"] == "Living room TV" and clients["aa:00:00:00:00:02"]["known"]
    assert clients["aa:00:00:00:00:03"]["known"] and "in_router_list" not in clients["aa:00:00:00:00:03"]


def test_known_device_seen_after_the_list_was_made(use, monkeypatch, tmp_path):
    """An own device that turns up later is not new, even though history never saw it."""
    use()
    call(server.scan_wifi, 5)
    call(server.scan_stations)
    own = tmp_path / "known.json"
    own.write_text(json.dumps({"aa:00:00:00:00:05": "TV"}))
    monkeypatch.setattr(server, "KNOWN_DEVICES", str(own))
    kind, before = RESULTS["scan_stations"]
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + [
        {"bssid": AP, "client": "aa:00:00:00:00:05", "channel": 1, "rssi": -40, "frames": 1}]))
    assert call(server.scan_stations)["new_clients"] == []


def test_neighbour_history(use, monkeypatch):
    use()
    call(server.scan_wifi, 5)
    kind, before = RESULTS["scan_stations"]
    other = "bb:00:00:00:00:01"
    street = [{"bssid": other, "client": "cc:00:00:00:00:01", "channel": 6, "rssi": -80, "frames": 2},
              {"bssid": other, "client": other, "channel": 6, "rssi": -70, "frames": 1}]  # AP to itself
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + street))
    first = call(server.scan_stations)
    assert first["new_neighbours"] == [] and first["neighbours"]["known"] == 1, "learning run"
    assert first["neighbours"]["new"] == 0
    assert other not in [c["mac"] for n in first["networks"] for c in n["clients"]], "AP's own frames dropped"

    later = street + [{"bssid": other, "client": "cc:00:00:00:00:02", "channel": 6, "rssi": -60, "frames": 1},
                      {"bssid": other, "client": "de:00:00:00:00:03", "channel": 6, "rssi": -90, "frames": 1}]
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + later))
    again = call(server.scan_stations)
    assert sorted(c["mac"] for c in again["new_neighbours"]) == ["cc:00:00:00:00:02", "de:00:00:00:00:03"]
    assert again["new_neighbour_count"] == 2
    assert again["neighbours"] == {**again["neighbours"], "known": 3, "new": 2, "new_fixed_address": 1}
    entry = server.history().data["neighbours"]["cc:00:00:00:00:01"]
    assert entry["sightings"] == 2 and entry["best_rssi"] == -80 and entry["learned"]
    assert call(server.scan_stations)["new_neighbours"] == []


def test_neighbours_kept_off_own_networks(use):
    use()
    call(server.scan_wifi, 5)
    call(server.scan_stations)
    assert server.history().data["neighbours"] == {}, "own clients are not neighbours"


def test_attacks(use):
    fake = use()
    call(server.scan_wifi, 5)  # learns that AP announces the watched name
    found = call(server.scan_attacks)
    assert fake.requests[-1]["cmd"] == "scan_attacks" and fake.requests[-1]["seconds"] == 20
    assert fake.requests[-1]["channels"] == [1] and found["channels"] == [1], "stays on our AP's channel"
    assert [k["frames"] for k in found["kicks"]] == [120, 2]
    assert found["kicks"][0]["ssid"] == "Home[m\ufffd" and found["kicks"][0]["band"] == "2.4GHz"
    alerts = found["alerts"]
    assert len(alerts) == 3, alerts
    assert alerts[0].startswith("Deauth attack on Home[m\ufffd (2.4GHz): 120 deauth frames from de:ad:be:ef:00:01")
    assert "118 to every device" in alerts[0]
    twin = [a for a in alerts if a.startswith("Fake access point 02:11:22:33:44:55 announces your network Home[m\ufffd")]
    karma = [a for a in alerts if a.startswith("Karma access point 02:66:66:66:66:66")]
    assert len(twin) == 1 and len(karma) == 1 and "9 network names" in karma[0]
    assert not any("02:77" in a for a in alerts), "a guest network beaconing two names is normal"
    assert not any("disassoc" in a for a in alerts), "2 frames from the AP itself are normal"
    assert call(server.scan_attacks)["alerts"] == [], "reported once"
    assert any(s["cmd"] == "show_alert" for s in fake.shown), "alerts reach the screen"
    assert not any(s["cmd"] == "show_summary" and "attacks" in s for s in fake.shown), "no count line"


def test_attacks_before_any_wifi_scan(use):
    fake = use()
    found = call(server.scan_attacks)
    assert "channels" not in fake.requests[-1] and found["channels"] == "all"
    assert any(a.startswith("Deauth") for a in found["alerts"]), "own BSSIDs are compiled in, so the deauth rule applies immediately"
    assert any(a.startswith("Fake access point") for a in found["alerts"]), "our name among others is still suspect"


def test_attack_rules():
    from history import History, ATTACK_REPEAT
    import tempfile, time as t
    h = History(__import__("pathlib").Path(tempfile.mkdtemp()) / "h.json")
    mine = {"08:33:ed:86:62:28"}
    kick = {"bssid": "08:33:ed:86:62:28", "ssid": "Home", "source": "aa:bb:cc:dd:ee:ff", "kind": "deauth",
            "frames": 20, "broadcast": 0, "protected": 9, "band": "2.4GHz"}
    assert len(h.update_attacks([kick], [], mine, {"Home"})) == 1, "20 frames, mostly unprotected"
    h2 = History(__import__("pathlib").Path(tempfile.mkdtemp()) / "h.json")
    assert h2.update_attacks([{**kick, "frames": 19}], [], mine, {"Home"}) == [], "below the threshold"
    assert h2.update_attacks([{**kick, "protected": 10}], [], mine, {"Home"}) == [], "half protected: 802.11w, the AP itself"
    assert h2.update_attacks([{**kick, "bssid": "02:00:00:00:00:01"}], [], mine, {"Home"}) == [], "not our AP"
    # test_pmf spoofs one of our own APs as the source: our deliberate frames
    # must never be reported as an attacker, even at flood-level counts.
    assert h2.update_attacks([{**kick, "source": "08:33:ed:86:62:28"}], [], mine,
                             {"Home"}) == [], "our own AP as spoofed source is not an attack"
    karma = {"bssid": "02:66:66:66:66:66", "ssids": ["a", "b", "c", "d"], "names_total": 4, "beacons": 5,
             "probe_responses": 5, "band": "2.4GHz", "rssi": -60}
    assert h2.update_attacks([], [karma], mine, {"Home"}) == [], "as many beacons as probe responses"
    assert len(h2.update_attacks([], [{**karma, "probe_responses": 6}], mine, {"Home"})) == 1
    twin = {**karma, "bssid": "08:33:ed:86:62:28", "ssids": ["Home", "x"], "names_total": 2}
    assert h2.update_attacks([], [twin], mine, {"Home"}) == [], "our own AP"
    # repeats after ATTACK_REPEAT
    h.data["attacks"]["kick/08:33:ed:86:62:28/aa:bb:cc:dd:ee:ff"]["alerted"] -= ATTACK_REPEAT + 1
    assert len(h.update_attacks([kick], [], mine, {"Home"})) == 1


def test_attacks_need_new_firmware(use, monkeypatch):
    fake = use()
    monkeypatch.delitem(RESULTS, "scan_attacks")
    with pytest.raises(ToolError, match="0.6.1"):
        call(server.scan_attacks)
    monkeypatch.setattr(server, "C5", Biscuit("aa:bb:cc:dd:ee:ff"))
    with pytest.raises(ToolError, match="Sentinel"):
        call(server.scan_attacks)


def test_wifi_devices_without_a_router_file(use):
    use()
    call(server.scan_wifi, 5)
    found = call(server.scan_stations)
    assert "in_router_list" not in found["your_networks"][0]["clients"][0]


def test_zigbee(use, monkeypatch):
    use()
    first = call(server.scan_zigbee)
    assert first["total"] == 1 and first["changes"] == {"first_scan": True, "new": []}
    kind, nets = RESULTS["scan_zigbee"]
    monkeypatch.setitem(RESULTS, "scan_zigbee", (kind, nets + [{**nets[0], "pan": "0x9999", "kind": None}]))
    assert [n["pan"] for n in call(server.scan_zigbee)["changes"]["new"]] == ["0x9999"]
    monkeypatch.setattr(server, "C5", Biscuit("aa:bb:cc:dd:ee:ff"))
    with pytest.raises(ToolError, match="Sentinel"):
        call(server.scan_zigbee)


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


def shown(fake, cmd):
    return [{k: v for k, v in r.items() if k not in ("v", "id", "cmd")} for r in fake.shown if r["cmd"] == cmd]


def test_screen(use, monkeypatch):
    fake = use()
    wifi = call(server.scan_wifi, 5)
    assert wifi["screen"] == "updated"
    (summary,) = shown(fake, "show_summary")
    assert summary["wifi"] == 2 and len(summary["time"]) == 5 and not shown(fake, "show_alert")

    monkeypatch.setattr(server, "TRACKER_MIN_RSSI", -80)  # the simulated tags are at -70
    call(server.scan_bluetooth)
    now = history.time.time()
    monkeypatch.setattr(history.time, "time", lambda: now + 1900)
    call(server.scan_bluetooth)
    monkeypatch.setattr(history.time, "time", lambda: now + 3700)
    found = call(server.scan_bluetooth)
    assert found["screen"] == "updated"
    summary = shown(fake, "show_summary")[-1]
    assert summary["wifi"] == 2 and summary["ble"] == 2
    (alert,) = shown(fake, "show_alert")
    assert alert["alert_id"] == 1 and alert["text"] == "AirTag nearby 61 min, -70 dBm"

    fake.shown.clear()
    call(server.scan_zigbee)
    assert shown(fake, "show_summary")[-1]["zigbee"] == 1
    assert [a["alert_id"] for a in shown(fake, "show_alert")] == [1], "recent alerts are resent"


def test_screen_new_wifi_device(use, monkeypatch):
    fake = use()
    call(server.scan_wifi, 5)
    call(server.scan_stations)
    kind, before = RESULTS["scan_stations"]
    monkeypatch.setitem(RESULTS, "scan_stations", (kind, before + [
        {"bssid": AP, "client": "aa:00:00:00:00:02", "channel": 1, "rssi": -40, "frames": 1}]))
    found = call(server.scan_stations)
    assert found["screen"] == "updated"
    (alert,) = shown(fake, "show_alert")
    assert alert["text"] == "New device on Home[m?: aa:00:00:00:00:02"
    assert shown(fake, "show_summary")[-1]["clients"] == 3


def test_screen_text():
    assert server.screen_text("Caf\u00e9\x1b[31m") == "Caf??[31m"
    long = server.screen_text("x" * 200)
    assert len(long) == server.SCREEN_TEXT_MAX and long.endswith("...")


def test_screen_is_optional(use, monkeypatch):
    use(screen=False)
    assert call(server.scan_wifi, 5)["screen"] == "no screen"

    async def broken(*args):
        raise sentinel.SentinelError("unplugged")
    monkeypatch.setattr(server.C5, "show", broken)
    found = call(server.scan_wifi, 5)
    assert found["total"] == 2 and found["screen"] == "not updated: unplugged"


def test_biscuit_has_no_screen():
    assert asyncio.run(Biscuit("aa:bb:cc:dd:ee:ff").show({}, [])) is False


def test_learn_hidden(use):
    fake = use()
    call(server.scan_wifi, 5)
    found = call(server.learn_hidden, 20)
    req = fake.requests[-1]
    assert req["cmd"] == "learn_hidden" and req["channels"] == [1]
    assert found["learned"] == [{"bssid": "aa:aa:aa:aa:aa:01", "ssid": "Hidden", "channel": 149,
                                "band": "5GHz", "rssi": -70}]
    assert len(found["new"]) == 1
    assert call(server.learn_hidden)["new"] == [], "same name learned once"
    assert found["screen"] == "updated"


def test_hidden_name_fills_wifi_history(use):
    fake = use()
    call(server.scan_wifi, 5)  # aa:...:01 on ch 149 has an empty ssid in RESULTS
    assert server.history().data["wifi"]["aa:aa:aa:aa:aa:01"]["ssid"] == ""
    call(server.learn_hidden, 20)
    assert server.history().data["wifi"]["aa:aa:aa:aa:aa:01"]["ssid"] == "Hidden"


def test_test_deauth(use):
    fake = use()
    result = call(server.test_deauth, 4)
    req = fake.requests[-1]
    assert req == {"v": 1, "id": req["id"], "cmd": "test_deauth", "frames": 4}, "no MAC or channel from host"
    assert result["result"] == [{"sent": 3, "failed": 0, "acked": 3}]
    assert "your own" in result["note"]


def test_new_tools_need_new_firmware(use, monkeypatch):
    use()
    monkeypatch.delitem(RESULTS, "learn_hidden")
    monkeypatch.delitem(RESULTS, "test_deauth")
    with pytest.raises(ToolError, match="0.7.0"):
        call(server.learn_hidden)
    with pytest.raises(ToolError, match="0.7.0"):
        call(server.test_deauth)
    monkeypatch.setattr(server, "C5", Biscuit("aa:bb:cc:dd:ee:ff"))
    with pytest.raises(ToolError, match="Sentinel"):
        call(server.test_deauth)


def test_stations_stays_on_own_channels(use):
    fake = use()
    call(server.scan_wifi, 5)
    result = call(server.scan_stations, 20)
    assert fake.requests[-1]["channels"] == [1] and result["channels"] == [1]


def test_probe_evil_twin_and_karma(use):
    fake = use()
    call(server.scan_wifi, 5)
    first = call(server.scan_probe)
    assert fake.requests[-1]["cmd"] == "scan_probe" and fake.requests[-1]["channels"] == [1]
    assert first["alerts"] == [
        "Karma access point 02:66:66:66:66:66 answered a made-up name (channel 149)"], "karma is never learned"
    assert first["canary"] == "px7f3a" and len(first["karma"]) == 1
    second = call(server.scan_probe)
    assert any(a.startswith("Evil twin: Home[m\ufffd announced by 02:aa:bb:cc:dd:ee") for a in second["alerts"])
    assert any(a.startswith("Karma access point 02:66:66:66:66:66 answered a made-up name") for a in second["alerts"])
    assert not any("02:77:77:77:77:77" in a for a in second["alerts"]), "unrelated networks are not twins"
    third = call(server.scan_probe)
    assert [a for a in third["alerts"] if a.startswith("Evil twin")] == [], "twin known after the first alert"
    assert call(server.scan_probe, channels=[1, 149])["networks"][0]["ssid"] == "Home[m\ufffd"
    assert "02:aa:bb:cc:dd:ee" not in server.own_bssids(), "a stranger claiming a watched name is not our AP"


def test_test_calibrate(use):
    fake = use()
    result = call(server.test_calibrate, 6)
    req = fake.requests[-1]
    assert req == {"v": 1, "id": req["id"], "cmd": "test_calibrate", "frames": 6}, "no target from host"
    assert result["result"] == [{"sent": 6, "failed": 0, "acked": 6, "heard": 2}]
    assert "cannot receive its own" in result["note"]


def test_test_pmf(use):
    fake = use()
    result = call(server.test_pmf, "76:2a:6c:9b:f2:90", 3)
    req = fake.requests[-1]
    assert req == {"v": 1, "id": req["id"], "cmd": "test_pmf", "addr": "76:2a:6c:9b:f2:90",
                   "frames": 3}, "only addr and frames may leave the host"
    assert result["result"][0]["sa_query"] == 1
    assert "evidence of 802.11w protection" in result["note"]
    assert "76:2a:6c:9b:f2:90" in result["note"]


def test_kick_client(use):
    fake = use()
    result = call(server.kick_client, "nest-mini", 2)
    req = fake.requests[-1]
    assert req == {"v": 1, "id": req["id"], "cmd": "test_pmf", "addr": "nest-mini",
                   "frames": 2}, "only the approved name and a frame count may leave the host"
    assert result["result"][0]["channel"] == 149
    assert "nest-mini" in result["note"] and "brief disruption was deliberate" in result["note"]


def test_kick_client_refuses_a_name_outside_the_allowlist(use):
    """The host may only name a compiled-in device; a bare MAC is not accepted."""
    fake = use()
    with pytest.raises(ToolError, match="iphone, nest-mini"):
        call(server.kick_client, "deskjet")
    with pytest.raises(ToolError, match="iphone, nest-mini"):
        call(server.kick_client, "76:2a:6c:9b:f2:90")  # an approved MAC, but not a name here
    assert fake.requests == [], "a refused name must not reach the radio"


def test_kick_client_reports_the_switch_being_off(use):
    """The C5's own switch is a second, independent gate: say so plainly."""
    use(errors={"test_pmf": "kick_disabled"})
    with pytest.raises(ToolError, match="switched OFF"):
        call(server.kick_client, "nest-mini")


def test_kick_client_reports_an_unapproved_target_from_firmware(use):
    """The firmware is the final authority; a stale mirror here must not be fatal."""
    use(errors={"test_pmf": "target_not_approved"})
    with pytest.raises(ToolError, match="approved for kicking"):
        call(server.kick_client, "nest-mini")


def test_kick_client_needs_firmware_0_10(use, monkeypatch):
    monkeypatch.delitem(RESULTS, "test_pmf")
    use()
    with pytest.raises(ToolError, match="0.10.0"):
        call(server.kick_client, "nest-mini")


def test_pmf_test_is_behind_the_same_switch(use):
    """test_pmf disconnects a real device too, so the switch gates it as well."""
    use(errors={"test_pmf": "kick_disabled"})
    with pytest.raises(ToolError, match="switched OFF"):
        call(server.test_pmf, "76:2a:6c:9b:f2:90", 1)


def test_kick_devices_mirror(use):
    use()
    devices = server.kick_devices()
    assert [d["name"] for d in devices] == ["iphone", "nest-mini"]
    assert devices[1]["mac"] == "f0:ef:86:3d:fa:b8" and devices[1]["channel"] == 1
    devices[0]["name"] = "tampered"
    assert server.kick_devices()[0]["name"] == "iphone", "callers get copies, not the module's list"


def test_status_reports_the_kick_switch(use):
    use()
    assert call(server.c5_status)["kick"] is True
    # Firmware older than 0.10.0 cannot say; absent must read as unknown, not off.
    old = {k: v for k, v in STATUS.items() if k != "kick"}
    use(status=old)
    assert call(server.c5_status)["kick"] is None
def test_test_pmf_without_sa_query_is_inconclusive(use, monkeypatch):
    monkeypatch.setitem(RESULTS, "test_pmf", ("test_deauth", [{"sent": 1, "failed": 0, "acked": 1,
                                                               "sa_query": 0, "channel": 149,
                                                               "ap": "08:33:ed:86:62:27"}]))
    use()
    result = call(server.test_pmf, "76:2a:6c:9b:f2:90", 1)
    assert "inconclusive" in result["note"].lower()
    assert "not PMF-protected" not in result["note"]


def test_ble_read_tool(use):
    fake = use()
    result = call(server.ble_read, "01:02:03:04:05:06", True)
    req = fake.requests[-1]
    assert req["cmd"] == "ble_read" and req["addr"] == "01:02:03:04:05:06" and req["random"] is True
    assert result["device"]["name"] == "Govee" and result["device"]["model"] == "H619D"
    with pytest.raises(ToolError, match="addr must be aa:bb"):
        call(server.ble_read, "not-a-mac")


def test_080_tools_need_new_firmware(use, monkeypatch):
    use()
    monkeypatch.delitem(RESULTS, "scan_probe")
    monkeypatch.delitem(RESULTS, "ble_read")
    monkeypatch.delitem(RESULTS, "test_calibrate")
    monkeypatch.delitem(RESULTS, "test_pmf")
    with pytest.raises(ToolError, match="0.9.0"):
        call(server.test_pmf, "76:2a:6c:9b:f2:90")
    with pytest.raises(ToolError, match="0.8.1"):
        call(server.test_calibrate)
    with pytest.raises(ToolError, match="0.8.0"):
        call(server.scan_probe)
    with pytest.raises(ToolError, match="0.8.0"):
        call(server.ble_read, "01:02:03:04:05:06")
