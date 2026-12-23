"""Remembers what earlier scans saw, so a new scan can report what changed."""

import json
import os
import time
from pathlib import Path

MAX_ENTRIES = 5000  # someone nearby could broadcast endless fake networks


class History:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"wifi": {}, "bluetooth": {}}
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
