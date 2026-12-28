import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import biscuit
import history
from history import History

A, B = "aa:bb:cc:00:11:22", "aa:bb:cc:00:11:23"


def ap(bssid=A, ssid="Home", security="WPA2_PSK"):
    return {"ssid": ssid, "bssid": bssid, "band": "5GHz", "channel": 44, "rssi": -50,
            "security": security}


def test_wifi_parsing():
    got = biscuit.parse_wifi([
        f"DATA:AP:Cafe, upstairs,{A.upper()},149,-60,[WPA2_PSK]",
        f"DATA:AP:Cafe, upstairs,{A},149,-40,[WPA2_PSK]",
        f"DATA:AP:{B},{B},6,-30,[OPEN]",
        "DATA:AP:broken", "STATUS:done", "",
    ])
    assert [(n["ssid"], n["rssi"], n["band"], n["security"]) for n in got] == [
        ("", -30, "2.4GHz", "OPEN"), ("Cafe, upstairs", -40, "5GHz", "WPA2_PSK")]


def test_bluetooth_parsing():
    got = biscuit.parse_bluetooth([
        f"DATA:BT:,{A},-50,BLE", f"DATA:BT:Tag, blue,{A},-70,BLE,0201AA", "DATA:BT:x"])
    assert got == [{"name": "Tag, blue", "mac": A, "rssi": -50, "type": "BLE"}]


def test_names_are_sanitised():
    assert biscuit.clean("a\x1b[31m\n\u202eb\u200b") == "a[31mb"
    assert len(biscuit.clean("x" * 500)) == 64


def test_only_passive_commands():
    assert set(biscuit.SCANS.values()) == {
        "CMD:scanap:", "CMD:sniffbt:type=all", "CMD:scansta:"}
    assert biscuit.ANALYZE == "CMD:channelanalyze:"


def test_allow_list():
    for ok in ["CMD:scanap:", "CMD:scansta:", "CMD:channelanalyze:", "CMD:stopscan:",
               "CMD:channel:-s 6", "CMD:channel:-s 149"]:
        assert biscuit.allowed(ok), ok
    for bad in ["CMD:deauth:", "CMD:attack:type=deauth", "CMD:channel:-s 14",
                "CMD:channel:-s 6;CMD:deauth:", "CMD:channel:-s 6\nCMD:deauth:",
                "CMD:evilportal:", "CMD:scansta:x", "CMD:channelanalyze:6"]:
        assert not biscuit.allowed(bad), bad
    with pytest.raises(biscuit.BiscuitError):
        biscuit.set_channel(14)


def test_session_refuses_unlisted_command():
    with pytest.raises(biscuit.BiscuitError, match="allow-list"):
        asyncio.run(biscuit.session("aa:bb:cc:dd:ee:ff", [("CMD:deauth:", 1)]))


# Real scansta output (Biscuit DIY T-Dongle C5 1.4.16): address order varies.
STA = [
    "RSP:scansta:OK",
    "DATA:STA:1c:f2:9a:5b:54:eb,08:33:ed:86:62:28,1,-50",   # client, AP
    "DATA:STA:08:33:ed:86:62:28,5c:60:ba:8c:a0:30,1,-10",   # AP, client
    "DATA:STA:08:33:ed:86:62:27,33:33:00:00:00:16,149,-20", # AP -> multicast
    "DATA:STA:4e:03:aa:25:5d:28,a2:ff:70:26:9b:77,157,-69", # random client
    "DATA:STA:4e:03:aa:25:5d:28,a2:ff:70:26:9b:77,157,-60",
    "DATA:STA:44:11:46:5a:91:5c,12:22:33:44:55:66,4,-68",   # neither address known
    "DATA:STA:9c:c9:eb:29:99:4a,01:80:c2:00:00:13,157,-85",
    "DATA:STA:broken",
    "STATUS:1:Scan stopped",
]
KNOWN = {"08:33:ed:86:62:28": "CenturyLink4230", "a2:ff:70:26:9b:77": "Hot\x1bSpot",
         "08:33:ed:86:62:27": "Home-5G"}


def test_station_parsing():
    nets, unmatched = biscuit.parse_stations(STA, KNOWN)
    assert [(n["bssid"], n["client_count"]) for n in nets] == [
        ("08:33:ed:86:62:28", 2), ("a2:ff:70:26:9b:77", 1)]
    home = nets[0]
    assert home["ssid"] == "CenturyLink4230" and home["channel"] == 1
    assert [c["mac"] for c in home["clients"]] == ["5c:60:ba:8c:a0:30", "1c:f2:9a:5b:54:eb"]
    hot = nets[1]
    assert hot["ssid"] == "HotSpot"  # cleaned
    assert hot["clients"] == [{"mac": "4e:03:aa:25:5d:28", "rssi": -60, "randomized": True}]
    assert unmatched == 1  # 44:11:.. <-> 12:22:.. has no known AP


# Real channelanalyze output; the counter only rises, -99 = nothing heard.
def test_channel_parsing():
    lines = ["RSP:channelanalyze:OK", "STATUS:2:Channel Analyzer ch40",
             "DATA:CHANACT:40,22,,-99", "DATA:CHANACT:40,124,62:45:b8:45:bb:4b,-81",
             "DATA:CHANACT:40,200,ViWiFi,-77", "DATA:CHANACT:40,268,,-99",
             "DATA:CHANACT:11,999,Other,-20", "RSP:stopscan:OK"]
    got = biscuit.parse_channel(lines, 40, 3)
    assert got == {"channel": 40, "band": "5GHz", "packets_per_second": 82.0,
                   "strongest_rssi": -77, "strongest_source": "ViWiFi", "samples": 4}
    idle = biscuit.parse_channel(["DATA:CHANACT:140,0,,-99"] * 5, 140, 3)
    assert idle["packets_per_second"] == 0 and idle["strongest_rssi"] is None
    assert biscuit.parse_channel([], 6, 3)["packets_per_second"] is None


# Real 1.4.16 behaviour: after a channel change the firmware keeps reporting the
# previous channel's loudest source until a packet is heard on the new channel.
def test_silent_channel_has_no_source():
    stale = ["RSP:channel:OK", "RSP:channelanalyze:OK", "STATUS:2:Channel Analyzer ch48"]
    stale += ["DATA:CHANACT:48,0,a2:ff:70:26:9b:74,-65"] * 10
    got = biscuit.parse_channel(stale, 48, 5)
    assert got["packets_per_second"] == 0
    assert got["strongest_source"] == "" and got["strongest_rssi"] is None


def test_source_only_from_lines_with_new_packets():
    lines = [
        "DATA:CHANACT:153,0,New England Clam Router-5G,-16",   # carried over
        "DATA:CHANACT:153,0,New England Clam Router-5G,-16",
        "DATA:CHANACT:153,2,Neighbour,-88",                    # real packets
        "DATA:CHANACT:153,2,New England Clam Router-5G,-16",   # no new packets
    ]
    got = biscuit.parse_channel(lines, 153, 5)
    assert got["packets_per_second"] == 0.4
    assert (got["strongest_source"], got["strongest_rssi"]) == ("Neighbour", -88)


def test_busy_channel_source_unchanged():
    lines = ["DATA:CHANACT:44,0,Old,-10", "DATA:CHANACT:44,90,xfinitywifi,-59",
             "DATA:CHANACT:44,180,Other,-70", "DATA:CHANACT:44,262,xfinitywifi,-59"]
    got = biscuit.parse_channel(lines, 44, 3)
    assert (got["strongest_source"], got["strongest_rssi"]) == ("xfinitywifi", -59)
    assert got["packets_per_second"] == 87.3


def test_quietest_ignores_unmeasured():
    rows = [{"band": "5GHz", "channel": 36, "packets_per_second": 17.2},
            {"band": "5GHz", "channel": 48, "packets_per_second": None},
            {"band": "2.4GHz", "channel": 1, "packets_per_second": 160.0}]
    assert biscuit.quietest(rows) == {"5GHz": 36, "2.4GHz": 1}


def test_wifi_changes(tmp_path):
    f = tmp_path / "h.json"
    first = History(f).update_wifi([ap()], {"Home"})
    assert first["first_scan"] and not first["alerts"]
    same = History(f).update_wifi([ap()], {"Home"})
    assert not (same["new"] or same["alerts"] or same["security_changed"])
    twin = History(f).update_wifi([ap(), ap(B, security="OPEN")], {"Home"})
    assert [a["bssid"] for a in twin["alerts"]] == [B] and len(twin["new"]) == 1
    down = History(f).update_wifi([ap(security="OPEN")], {"Home"})
    assert down["security_changed"][0]["previous_security"] == "WPA2_PSK"
    assert down["alerts"]


def test_hidden_then_revealed_is_not_new(tmp_path):
    h = History(tmp_path / "h.json")
    h.update_wifi([ap(ssid="")])
    assert not h.update_wifi([ap(ssid="Home")])["new"]
    assert not h.update_wifi([ap(ssid="")])["new"]
    assert h.update_wifi([ap(ssid="Other")])["new"]


def test_bluetooth_changes(tmp_path):
    h = History(tmp_path / "h.json")
    d = lambda n, m=A: {"name": n, "mac": m, "rssi": -50, "type": "BLE"}
    assert h.update_bluetooth([d("Tag")])["first_scan"]
    got = h.update_bluetooth([d("Tag", B), d("", B), d("Lamp"), d("Lamp", B)])
    assert [x["name"] for x in got["new_named"]] == ["Lamp"]


def test_bluetooth_history_keeps_latest_address(tmp_path):
    h = History(tmp_path / "h.json")
    d = lambda mac: {"name": "Speaker", "mac": mac, "rssi": -50, "type": "BLE"}
    h.update_bluetooth([d(A)])
    h.update_bluetooth([d(B)])
    assert h.data["bluetooth"]["Speaker"]["address"] == B


def test_bluetooth_history_tracks_each_observed_address(tmp_path):
    path = tmp_path / "h.json"
    h = History(path)
    h.update_bluetooth([
        {"name": "Phone", "mac": A, "rssi": -61, "randomized": True},
        {"name": "Phone", "mac": B, "rssi": -48, "randomized": True},
        {"name": "", "mac": "aa:bb:cc:00:11:24", "rssi": -72, "randomized": False},
    ])
    h.update_bluetooth([{"name": "Phone", "mac": A, "rssi": -54, "randomized": True}])
    entries = h.data["bluetooth_addresses"]
    assert set(entries) == {A, B, "aa:bb:cc:00:11:24"}
    assert entries[A]["name"] == "Phone" and entries[A]["sightings"] == 2
    assert entries[A]["rssi"] == -54 and entries[A]["best_rssi"] == -54
    assert entries[B]["name"] == "Phone" and entries[B]["randomized"] is True
    assert entries["aa:bb:cc:00:11:24"]["name"] == ""
    assert set(History(path).data["bluetooth_addresses"]) == set(entries)


def test_radio_health_history_is_bounded_and_per_channel(tmp_path):
    h = History(tmp_path / "h.json")
    h.update_radio_health([
        {"band": "2.4GHz", "channel": 1, "packets_per_second": 12.5,
         "strongest_rssi": -42, "strongest_source": "Nearby"},
    ])
    entries = list(h.data["radio_health"].values())
    assert len(entries) == 1
    assert entries[0]["channel"] == 1 and entries[0]["packets_per_second"] == 12.5
    assert entries[0]["strongest_source"] == "Nearby" and entries[0]["last_seen"]


def test_radio_health_discards_invalid_values(tmp_path):
    h = History(tmp_path / "h.json")
    h.update_radio_health([
        {"band": "6GHz", "channel": 37, "packets_per_second": 2},
        {"band": "2.4GHz", "channel": 0, "packets_per_second": 2},
        {"band": "5GHz", "channel": True, "packets_per_second": 2},
        {"band": "5GHz", "channel": 36, "packets_per_second": -1},
        {"band": "5GHz", "channel": 36, "packets_per_second": float("inf")},
        {"band": "5GHz", "channel": 36, "packets_per_second": 2,
         "strongest_rssi": float("nan")},
    ])
    entries = list(h.data["radio_health"].values())
    assert len(entries) == 1
    assert entries[0]["channel"] == 36 and entries[0]["packets_per_second"] == 2
    assert entries[0]["strongest_rssi"] is None


def test_bluetooth_duplicate_address_with_missing_rssi(tmp_path):
    h = History(tmp_path / "h.json")
    address = "aa:bb:cc:00:11:24"
    h.update_bluetooth([
        {"name": "", "mac": address, "rssi": None},
        {"name": "Tag", "mac": address, "rssi": -48},
        {"name": "Tag", "mac": address, "rssi": float("nan")},
    ])
    row = h.data["bluetooth_addresses"][address]
    assert row["name"] == "Tag" and row["rssi"] == -48 and row["best_rssi"] == -48


def test_history_address_and_radio_sections_obey_entry_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(history, "MAX_ENTRIES", 2)
    h = history.History(tmp_path / "h.json")
    h.update_bluetooth([
        {"name": "One", "mac": "aa:bb:cc:00:00:01", "rssi": -40},
        {"name": "Two", "mac": "aa:bb:cc:00:00:02", "rssi": -41},
        {"name": "Three", "mac": "aa:bb:cc:00:00:03", "rssi": -42},
    ])
    assert len(h.data["bluetooth_addresses"]) == 2
    ticks = iter([100, 101, 102])
    monkeypatch.setattr(history.time, "time", lambda: next(ticks))
    for channel in (1, 6, 11):
        h.update_radio_health([{"band": "2.4GHz", "channel": channel, "packets_per_second": 1.0}])
    assert len(h.data["radio_health"]) == 2


def test_exclusive_lock_is_not_reentrant_and_releases(tmp_path):
    async def go():
        async with biscuit.exclusive(tmp_path / "l"):
            with pytest.raises(biscuit.BiscuitError):
                async with biscuit.exclusive(tmp_path / "l", wait=0):
                    pass
        async with biscuit.exclusive(tmp_path / "l", wait=0):
            pass
    asyncio.run(go())
