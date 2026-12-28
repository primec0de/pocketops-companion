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
SCANS = {
    "wifi": "CMD:scanap:",
    "bluetooth": "CMD:sniffbt:type=all",
    "stations": "CMD:scansta:",  # hops channels, lists client<->AP frames
}
ANALYZE = "CMD:channelanalyze:"  # measures the channel the radio is on
STOP = "CMD:stopscan:"

# Channel changes only take a channel from this fixed set (radio tuning, no transmit).
CHANNELS = {
    "2.4GHz": (1, 6, 11),
    "5GHz": (36, 40, 44, 48, 149, 153, 157, 161, 165),
}
ALL_CHANNELS = frozenset(c for band in CHANNELS.values() for c in band)


def set_channel(channel: int) -> str:
    if channel not in ALL_CHANNELS:
        raise BiscuitError(f"Channel {channel} is not allowed.")
    return f"CMD:channel:-s {channel}"


def allowed(command: str) -> bool:
    """Every command sent to the dongle must pass this check."""
    if command in SCANS.values() or command in (ANALYZE, STOP):
        return True
    m = re.fullmatch(r"CMD:channel:-s (\d{1,3})", command)
    return bool(m) and int(m.group(1)) in ALL_CHANNELS

MAC = r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
AP_LINE = re.compile(rf"DATA:AP:(.*),({MAC}),(\d+),(-?\d+),([^,]*)")
BT_LINE = re.compile(rf"DATA:BT:(.*?),({MAC}),(-?\d+),([^,]*)(?:,.*)?")
STA_LINE = re.compile(rf"DATA:STA:({MAC}),({MAC}),(\d+),(-?\d+)")
CHAN_LINE = re.compile(r"DATA:CHANACT:(\d+),(\d+),(.*),(-?\d+)")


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


def is_group(mac: str) -> bool:
    """Broadcast/multicast address (not a device)."""
    return bool(int(mac[:2], 16) & 1)


def parse_stations(lines, known_aps):
    """Group client devices under the access point they talk to.

    Biscuit reports each frame's two addresses in either order. An address that
    is a known access point (from earlier scan_wifi runs) is the AP; the other is
    the client. Frames to broadcast/multicast addresses carry no client.
    Returns (networks, unmatched) where unmatched counts pairs with no known AP.
    """
    nets, unmatched = {}, set()
    for line in lines:
        m = STA_LINE.fullmatch(line)
        if not m:
            continue
        a, b, channel, rssi = m.groups()
        a, b, channel, rssi = a.lower(), b.lower(), int(channel), int(rssi)
        if is_group(a) or is_group(b):
            continue
        if (a in known_aps) == (b in known_aps):  # neither, or AP-to-AP
            if a not in known_aps:
                unmatched.add(tuple(sorted((a, b))))
            continue
        bssid, client = (a, b) if a in known_aps else (b, a)
        net = nets.setdefault(bssid, {
            "ssid": clean(known_aps[bssid]),
            "bssid": bssid,
            "channel": channel,
            "clients": {},
        })
        old = net["clients"].get(client)
        net["clients"][client] = {
            "mac": client,
            "rssi": max(rssi, old["rssi"]) if old else rssi,
            # Locally administered bit: phones use random per-network addresses.
            "randomized": bool(int(client[:2], 16) & 2),
        }
    out = []
    for net in nets.values():
        clients = sorted(net["clients"].values(), key=lambda c: -c["rssi"])
        out.append({**net, "clients": clients, "client_count": len(clients)})
    out.sort(key=lambda n: (-n["client_count"], n["bssid"]))
    return out, len(unmatched)


def parse_channel(lines, channel, seconds):
    """Summarise channelanalyze output for one channel.

    Lines are `DATA:CHANACT:<channel>,<packet counter>,<loudest source>,<rssi>`;
    -99 means nothing heard. The counter only rises, so use the change over the
    listening window. After a channel change the firmware keeps repeating the
    previous channel's loudest source until a packet arrives, so a source and
    rssi only count from a line whose counter rose since the previous line.
    """
    counts, loudest, best = [], "", -99
    for line in lines:
        m = CHAN_LINE.fullmatch(line)
        if not m or int(m.group(1)) != channel:
            continue
        count, rssi = int(m.group(2)), int(m.group(4))
        fresh = bool(counts) and count > counts[-1]
        counts.append(count)
        if fresh and rssi > best and rssi != -99:
            best, loudest = rssi, clean(m.group(3))
    packets = (max(counts) - min(counts)) if counts else 0
    return {
        "channel": channel,
        "band": "5GHz" if channel >= 32 else "2.4GHz",
        "packets_per_second": round(packets / seconds, 1) if counts else None,
        "strongest_rssi": None if best == -99 else best,
        "strongest_source": loudest,
        "samples": len(counts),
    }


def quietest(results):
    """Least busy measured channel per band."""
    out = {}
    for band in CHANNELS:
        measured = [r for r in results
                    if r["band"] == band and r["packets_per_second"] is not None]
        if measured:
            out[band] = min(measured, key=lambda r: r["packets_per_second"])["channel"]
    return out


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


async def session(address: str, steps):
    """Connect once and run fixed (command, listen_seconds) steps.

    Returns one list of response lines per step. Every command is checked with
    allowed() first; anything else is refused before connecting.
    """
    for command, _ in steps:
        if not allowed(command):
            raise BiscuitError("Refused to send a command outside the allow-list.")
    device = await find(address)
    lines, pending = [], bytearray()

    def on_data(_char, data):
        pending.extend(data)
        while (end := pending.find(b"\n")) >= 0:
            lines.append(pending[:end].decode("utf-8", "replace").strip("\r"))
            del pending[: end + 1]

    results = []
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
        try:
            for command, seconds in steps:
                lines.clear()
                await send(command)
                await asyncio.sleep(seconds)
                results.append(list(lines))
        finally:
            await send(STOP)
        await asyncio.sleep(1)  # let the last results arrive
        if results:
            results[-1].extend(lines[len(results[-1]):])
    return results


async def scan(address: str, kind: str, seconds: int):
    """Run one scan and return the raw response lines."""
    (lines,) = await session(address, [(SCANS[kind], seconds)])
    return lines


async def analyze_channels(address: str, channels, seconds: float):
    """Tune to each channel in turn and measure its traffic."""
    steps = []
    for ch in channels:
        steps += [(set_channel(ch), 0.8), (ANALYZE, seconds), (STOP, 0.5)]
    out = await session(address, steps)
    return [parse_channel(out[i * 3 + 1] + out[i * 3 + 2], ch, seconds)
            for i, ch in enumerate(channels)]


class Biscuit:
    """Same methods as sentinel.Sentinel. Each scan returns (results, how many were left out)."""

    def __init__(self, address):
        self.address = address

    def _check(self):
        if not re.fullmatch(MAC, self.address):
            raise BiscuitError("BISCUIT_ADDRESS is not set to the C5's Bluetooth address.")

    async def _lines(self, kind, seconds):
        self._check()
        return await scan(self.address, kind, seconds)

    async def status(self):
        self._check()
        return {"name": clean((await find(self.address)).name or "")}

    async def wifi(self, seconds):
        return parse_wifi(await self._lines("wifi", seconds)), 0

    async def bluetooth(self, seconds, names):
        return parse_bluetooth(await self._lines("bluetooth", seconds)), 0  # names has no effect

    async def stations(self, seconds, known):
        networks, _unmatched = parse_stations(await self._lines("stations", seconds), known)
        return networks, 0

    async def show(self, summary, alerts):
        return False  # Biscuit has no screen support

    async def zigbee(self, seconds):
        raise BiscuitError("Zigbee and Thread scans need Sentinel firmware on the C5.")

    async def ble_read(self, address, random_addr=False):
        raise BiscuitError("ble_read needs Sentinel firmware on the C5.")

    async def probe(self, channels=()):
        raise BiscuitError("scan_probe needs Sentinel firmware on the C5.")

    async def learn_hidden(self, seconds, channels=()):
        raise BiscuitError("Hidden-name learning needs Sentinel firmware on the C5.")

    async def deauth_test(self, frames):
        raise BiscuitError("The defensive deauth test needs Sentinel firmware on the C5.")

    async def calibrate(self, frames):
        raise BiscuitError("Calibration needs Sentinel firmware on the C5.")

    async def pmf_test(self, address, frames):
        raise BiscuitError("The 802.11w test needs Sentinel firmware on the C5.")

    async def attacks(self, seconds, known, channels=()):
        raise BiscuitError("Attack detection needs Sentinel firmware 0.6.1 or later on the C5.")

    async def channels(self, band, seconds, known):
        self._check()
        channels = [c for b, chs in CHANNELS.items() if band in (b, "both") for c in chs]
        results = await analyze_channels(self.address, channels, seconds)
        if not any(r["samples"] for r in results):
            raise BiscuitError("The C5 returned no channel data.")
        return results, 0
