"""Remembers what earlier scans saw, so a new scan can report what changed."""

import json
import os
import time
from pathlib import Path

LINGER_SECONDS = 3600  # a stray tag here this long is worth a look
LINGER_SIGHTINGS = 3  # in this many scans
TRACKER_MIN_RSSI = -60  # dBm; weaker tags are most likely next door
MAX_ENTRIES = 5000  # someone nearby could broadcast endless fake networks


class History:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"wifi": {}, "bluetooth": {}, "clients": {}, "trackers": {}, "zigbee": {},
                     "alerts": {}, "counts": {}}
        if path.exists():
            self.data.update(json.loads(path.read_text()))

    def _save(self):
        for kind, seen in self.data.items():
            if len(seen) > MAX_ENTRIES:
                newest = sorted(seen.items(), key=lambda kv: -kv[1]["last_seen"])
                self.data[kind] = dict(newest[:MAX_ENTRIES])
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1))
        os.replace(tmp, self.path)

    def update_wifi(self, networks, watched=()):
        seen, now = self.data["wifi"], int(time.time())
        first = not seen
        # Same address with a new name counts as new: names are what people read.
        new, changed, alerts = [], [], []
        for ap in networks:
            old = seen.get(ap["bssid"])
            is_new = old is None or (ap["ssid"] and old["ssid"] and old["ssid"] != ap["ssid"])
            if is_new:
                new.append(ap)
            elif old["security"] != ap["security"]:
                changed.append({**ap, "previous_security": old["security"]})
            if not first and ap["ssid"] in watched:
                if is_new:
                    alerts.append({**ap, "reason": "new access point using a watched name"})
                elif old["security"] != ap["security"]:
                    alerts.append({**ap, "reason": f"security was {old['security']}"})
        for ap in networks:
            old = seen.get(ap["bssid"], {})
            seen[ap["bssid"]] = {
                "ssid": ap["ssid"] or old.get("ssid", ""),
                "security": ap["security"],
                "first_seen": old.get("first_seen", now),
                "last_seen": now,
            }
        self._save()
        if first:
            return {"first_scan": True, "new": [], "security_changed": [], "alerts": []}
        return {"first_scan": False, "new": new, "security_changed": changed, "alerts": alerts}

    def update_bluetooth(self, devices):
        """Compare by name: phones and wearables change address all the time."""
        seen, now = self.data["bluetooth"], int(time.time())
        first = not seen
        new = {}
        for dev in devices:
            name = dev["name"]
            if name and name not in seen:
                new.setdefault(name, dev)
        for name in {d["name"] for d in devices if d["name"]}:
            seen[name] = {
                "first_seen": seen.get(name, {}).get("first_seen", now),
                "last_seen": now,
            }
        self._save()
        return {"first_scan": first, "new_named": [] if first else list(new.values())}

    def _touch(self, section, key, **details):
        """Record a sighting. Returns the entry as it was before, or None if new."""
        now, seen = int(time.time()), self.data[section]
        old = seen.get(key)
        seen[key] = {**details, "first_seen": old["first_seen"] if old else now, "last_seen": now}
        return old

    def update_clients(self, clients, router):
        """Devices on the user's own Wi-Fi. Returns those never seen before.

        The first run learns everything the router knows, so that devices which are
        quiet during that scan are not reported as new later.
        """
        first = not self.data["clients"]
        if first:
            for mac in router:
                self._touch("clients", mac, ssid="")
        new = [c for c in clients if not self._touch("clients", c["mac"], ssid=c["ssid"])]
        self._save()
        return {"first_scan": first, "new_clients": [] if first else new}

    def update_trackers(self, devices, min_rssi=TRACKER_MIN_RSSI):
        """Returns tags away from their owner that have stayed close: strong signal, seen
        in several scans over an hour. Each address is reported once."""
        lingering = []
        for d in devices:
            old = self.data["trackers"].get(d["mac"]) or {}
            self._touch("trackers", d["mac"], kind=d["tracker"]["kind"],
                        sightings=old.get("sightings", 0) + 1, alerted=old.get("alerted", False))
            entry = self.data["trackers"][d["mac"]]
            here = entry["last_seen"] - entry["first_seen"]
            if (d["tracker"]["away_from_owner"] and not entry["alerted"] and d["rssi"] >= min_rssi
                    and entry["sightings"] >= LINGER_SIGHTINGS and here >= LINGER_SECONDS):
                entry["alerted"] = True
                lingering.append({**d, "minutes_nearby": here // 60, "scans": entry["sightings"]})
        self._save()
        return lingering

    def update_zigbee(self, networks):
        first = not self.data["zigbee"]
        new = [n for n in networks if not self._touch("zigbee", f"{n['pan']}/{n['channel']}", kind=n["kind"])]
        self._save()
        return {"first_scan": first, "new": [] if first else new}

    def add_alerts(self, texts):
        """Number new alerts for the C5's screen. Ids keep increasing."""
        now, alerts = int(time.time()), self.data["alerts"]
        next_id = max(map(int, alerts), default=0) + 1
        for text in texts:
            alerts[str(next_id)] = {"text": text, "time": time.strftime("%H:%M", time.localtime(now)),
                                    "last_seen": now}
            next_id += 1
        self._save()

    def recent_alerts(self, hours=24, limit=8):
        since = time.time() - hours * 3600
        recent = [{"id": int(k), **a} for k, a in self.data["alerts"].items() if a["last_seen"] >= since]
        return sorted(recent, key=lambda a: a["id"])[-limit:]

    def set_count(self, kind, count):
        self.data["counts"][kind] = {"count": count, "last_seen": int(time.time())}
        self._save()

    def summary(self):
        counts = self.data["counts"]
        newest = max((c["last_seen"] for c in counts.values()), default=0)
        return {**{k: c["count"] for k, c in counts.items()},
                "time": time.strftime("%H:%M", time.localtime(newest)) if newest else ""}
