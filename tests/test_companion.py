import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import biscuit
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
    assert set(biscuit.SCANS.values()) == {"CMD:scanap:", "CMD:sniffbt:type=all"}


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


def test_lock_blocks_second_scan(tmp_path):
    async def go():
        async with biscuit.exclusive(tmp_path / "l"):
            with pytest.raises(biscuit.BiscuitError):
                async with biscuit.exclusive(tmp_path / "l", wait=0):
                    pass
        async with biscuit.exclusive(tmp_path / "l", wait=0):
            pass
    asyncio.run(go())
