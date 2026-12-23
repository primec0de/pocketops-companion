"""Bluetooth client for a dongle running Biscuit firmware. Passive scans only.

Protocol: newline-delimited text over GATT. Commands go to CMD_CHAR; replies
arrive as notifications on RSP_CHAR. Nothing is sent until we subscribe.
"""

import asyncio
import contextlib
import datetime
import fcntl
import re
import time
import unicodedata
from pathlib import Path

from bleak import BleakClient, BleakScanner

SERVICE = "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
CMD_CHAR = "beb5483e-36e1-4688-b7f5-ea07361b26a8"
RSP_CHAR = "beb5483e-36e1-4688-b7f5-ea07361b26a9"

# The only scan commands this program can send. The firmware also has transmit
# and attack commands: do not add a way to pass command text through.
SCANS = {"wifi": "CMD:scanap:", "bluetooth": "CMD:sniffbt:type=all"}
STOP = "CMD:stopscan:"

MAC = r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
AP_LINE = re.compile(rf"DATA:AP:(.*),({MAC}),(\d+),(-?\d+),([^,]*)")
BT_LINE = re.compile(rf"DATA:BT:(.*?),({MAC}),(-?\d+),([^,]*)(?:,.*)?")


class BiscuitError(Exception):
    """A problem worth showing to the user as is."""


def clean(text: str, limit: int = 64) -> str:
    """Drop control, invisible and direction-changing characters; cap length."""
    kept = "".join(c for c in text if unicodedata.category(c)[0] != "C")
    return kept.strip()[:limit]


def parse_wifi(lines):
    """One entry per access point, strongest sighting first."""
    found = {}
    for line in lines:
        m = AP_LINE.fullmatch(line)
        if not m:
            continue
        ssid, bssid, channel, rssi, security = m.groups()
        bssid, channel, rssi = bssid.lower(), int(channel), int(rssi)
        # Biscuit reports the access point's own address as the name if hidden.
        name = "" if ssid.lower() == bssid else clean(ssid)
        if bssid not in found or rssi > found[bssid]["rssi"]:
            found[bssid] = {
                "ssid": name,
                "bssid": bssid,
                "band": "5GHz" if channel >= 32 else "2.4GHz",
                "channel": channel,
                "rssi": rssi,
                "security": clean(security.strip("[]")),
            }
    return sorted(found.values(), key=lambda a: -a["rssi"])


def parse_bluetooth(lines):
    """One entry per address, strongest sighting first."""
    found = {}
    for line in lines:
        m = BT_LINE.fullmatch(line)
        if not m:
            continue
        name, mac, rssi, kind = m.groups()
        mac, rssi, name = mac.lower(), int(rssi), clean(name)
        old = found.get(mac)
        if old:
            name = name or old["name"]
            rssi = max(rssi, old["rssi"])
        found[mac] = {"name": name, "mac": mac, "rssi": rssi, "type": clean(kind)}
    return sorted(found.values(), key=lambda d: -d["rssi"])


@contextlib.asynccontextmanager
async def exclusive(path: Path, wait: float = 60):
    """One scan at a time, even across processes (chat session + cron job)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as handle:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise BiscuitError("Another scan is still running. Try again shortly.")
                await asyncio.sleep(0.5)
        yield  # closing the file releases the lock


async def find(address: str, timeout: float = 10):
    device = await BleakScanner.find_device_by_address(address, timeout=timeout)
    if device is None:
        raise BiscuitError(
            f"C5 {address} not found. Check that it is powered, in Bluetooth range, "
            "and not connected to the Biscuit phone app."
        )
    return device


async def scan(address: str, kind: str, seconds: int):
    """Run one scan and return the raw response lines."""
    command = SCANS[kind]
    device = await find(address)
    lines, pending = [], bytearray()

    def on_data(_char, data):
        pending.extend(data)
        while (end := pending.find(b"\n")) >= 0:
            lines.append(pending[:end].decode("utf-8", "replace").strip("\r"))
            del pending[: end + 1]

    async with BleakClient(device, timeout=20) as client:
        if client.services.get_service(SERVICE) is None:
            raise BiscuitError(f"{address} is not running Biscuit firmware.")

        async def send(text):
            await client.write_gatt_char(CMD_CHAR, text.encode(), response=False)

        await client.start_notify(RSP_CHAR, on_data)
        await asyncio.sleep(1.5)
        now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        await send(f"TIME:SYNC:{now}:")
        await asyncio.sleep(0.3)
        lines.clear()
        try:
            await send(command)
            await asyncio.sleep(seconds)
        finally:
            await send(STOP)
        await asyncio.sleep(1)  # let the last results arrive
    return lines
