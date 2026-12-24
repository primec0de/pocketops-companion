"""Names for devices on your own networks, from files other programs keep up to date.

ROUTER_DEVICES: {"dhcp_leases": [{"mac", "ip", "name"}], "neighbors": [{"mac", "ip"}]}
DEVICE_NAMES:   {"<ip>": "<name>"}, preferred over the name the device gave the router
"""

import json
from pathlib import Path

from biscuit import clean


def _load(path):
    try:
        data = json.loads(Path(path).expanduser().read_text()) if path else {}
    except (OSError, ValueError):
        return {}  # naming is a bonus; a scan must work without it
    return data if isinstance(data, dict) else {}


def router_devices(router_file, names_file):
    """{mac: {"ip", "name"}} for every device the router knows."""
    router, names = _load(router_file), _load(names_file)
    out = {}
    for row in [*(router.get("dhcp_leases") or []), *(router.get("neighbors") or [])]:
        mac, ip = str(row.get("mac", "")).lower(), str(row.get("ip", ""))
        if not mac or ":" in ip:  # IPv4 is enough to identify a device
            continue
        given = str(row.get("name") or "").strip("*")
        entry = out.setdefault(mac, {"ip": ip, "name": ""})
        entry["name"] = entry["name"] or clean(str(names.get(ip) or given))
    return out
