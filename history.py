"""Remembers what earlier scans saw, so a new scan can report what changed."""

import json
import math
import os
import re
import time
from pathlib import Path

LINGER_SECONDS = 3600  # a stray tag here this long is worth a look
LINGER_SIGHTINGS = 3  # in this many scans
TRACKER_MIN_RSSI = -60  # dBm; weaker tags are most likely next door
KICK_FLOOD = 20  # deauth/disassoc frames from one sender in one scan
KARMA_NAMES = 4  # distinct names from one access point, mostly in probe responses
ATTACK_REPEAT = 6 * 3600  # seconds before the same attack is reported again
MAX_ENTRIES = 5000  # someone nearby could broadcast endless fake networks


class History:
    def __init__(self, path: Path):
        self.path = path
        self.data = {"wifi": {}, "bluetooth": {}, "bluetooth_addresses": {}, "radio_health": {},
                     "clients": {}, "neighbours": {}, "trackers": {}, "zigbee": {}, "attacks": {},
                     "hidden": {}, "twins": {}, "alerts": {}, "counts": {}}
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
                "channel": ap.get("channel", old.get("channel")),
                "first_seen": old.get("first_seen", now),
                "last_seen": now,
            }
        self._save()
        if first:
            return {"first_scan": True, "new": [], "security_changed": [], "alerts": []}
        return {"first_scan": False, "new": new, "security_changed": changed, "alerts": alerts}

    def update_bluetooth(self, devices):
        """Compare by name, retaining the strongest current address for display.

        Phones and wearables may rotate addresses; the stored address is the most
        recently observed one, not a stable identity.
        """
        seen, now = self.data["bluetooth"], int(time.time())
        first = not seen
        latest = {}
        for dev in devices:
            name = dev.get("name")
            if not name:
                continue
            old = latest.get(name)
            if old is None or dev.get("rssi", -999) > old.get("rssi", -999):
                latest[name] = dev
        new = {name: dev for name, dev in latest.items() if name not in seen}
        for name, dev in latest.items():
            old = seen.get(name, {})
            seen[name] = {
                "address": dev.get("mac") or old.get("address", ""),
                "first_seen": old.get("first_seen", now),
                "last_seen": now,
            }

        # Address records are observations, not stable identities: randomized BLE
        # addresses remain separate even when they advertise the same name.
        def valid_rssi(value):
            return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)

        address_rows = {}
        for dev in devices:
            address = dev.get("mac")
            if not isinstance(address, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", address):
                continue
            address = address.lower()
            old_row = address_rows.get(address)
            rssi = dev.get("rssi")
            old_rssi = old_row.get("rssi") if old_row else None
            if old_row is None or (valid_rssi(rssi) and (not valid_rssi(old_rssi) or rssi > old_rssi)):
                address_rows[address] = dev
        addresses = self.data["bluetooth_addresses"]
        for address, dev in address_rows.items():
            old = addresses.get(address, {})
            rssi = dev.get("rssi")
            old_best = old.get("best_rssi")
            candidates = [v for v in (old_best, rssi)
                          if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)]
            addresses[address] = {
                "name": dev.get("name") or old.get("name", ""),
                "randomized": bool(dev.get("randomized")),
                "rssi": rssi if valid_rssi(rssi) else None,
                "best_rssi": max(candidates) if candidates else None,
                "sightings": old.get("sightings", 0) + 1,
                "first_seen": old.get("first_seen", now),
                "last_seen": now,
            }
        self._save()
        return {"first_scan": first, "new_named": [] if first else list(new.values())}

    def update_radio_health(self, channels):
        """Store bounded passive channel observations; no device identity is inferred."""
        now, seen = int(time.time()), self.data["radio_health"]
        for row in channels:
            if not isinstance(row, dict):
                continue
            band, channel = row.get("band"), row.get("channel")
            pps = row.get("packets_per_second")
            valid_channel = ((band == "2.4GHz" and isinstance(channel, int) and not isinstance(channel, bool)
                              and 1 <= channel <= 14)
                             or (band == "5GHz" and isinstance(channel, int) and not isinstance(channel, bool)
                                 and 32 <= channel <= 196))
            if (not valid_channel or not isinstance(pps, (int, float)) or isinstance(pps, bool)
                    or not math.isfinite(pps) or pps < 0):
                continue
            key = f"{now}/{band}/{channel}"
            rssi = row.get("strongest_rssi")
            valid_rssi = (isinstance(rssi, (int, float)) and not isinstance(rssi, bool)
                          and math.isfinite(rssi))
            seen[key] = {
                "band": band, "channel": channel, "packets_per_second": pps,
                "strongest_rssi": rssi if valid_rssi else None,
                "strongest_source": row.get("strongest_source", ""), "last_seen": now,
            }
        self._save()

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

    def update_neighbours(self, clients):
        """Devices on other people's Wi-Fi. Returns those never seen before.

        The first run only learns (entries marked `learned`), so a fresh history does
        not report the whole street as new. Random addresses are kept but flagged:
        a phone that rotates its address looks like a new device each time.
        """
        seen = self.data["neighbours"]
        first = not seen
        new = []
        for c in clients:
            old = seen.get(c["mac"]) or {}
            rssi = c.get("rssi")
            best = max((r for r in (old.get("best_rssi"), rssi) if r is not None), default=None)
            if not self._touch("neighbours", c["mac"], ssid=c["ssid"] or old.get("ssid", ""), bssid=c["bssid"],
                               randomized=bool(c.get("randomized")), best_rssi=best,
                               sightings=old.get("sightings", 0) + 1, learned=old.get("learned", first)):
                new.append(c)
        self._save()
        return {"first_scan": first, "new_neighbours": [] if first else new}

    def neighbour_summary(self, hours=24):
        """Counts for reports: how many neighbour devices are known, and how many first
        turned up in the last `hours` (not counting the learning run)."""
        seen = self.data["neighbours"]
        since = time.time() - hours * 3600
        fresh = [e for e in seen.values() if e["first_seen"] >= since and not e.get("learned")]
        return {
            "known": len(seen),
            "new": len(fresh),
            "new_fixed_address": sum(not e.get("randomized") for e in fresh),
            "hours": hours,
            "tracking_since": min((e["first_seen"] for e in seen.values()), default=None),
        }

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

    def update_attacks(self, kicks, multis, own_bssids, watched):
        """Returns alert texts for attacks on the user's networks, each at most once per
        ATTACK_REPEAT. own_bssids: the user's access points; watched: their network names.

        - a deauth/disassoc flood (KICK_FLOOD frames or more from one sender, mostly not
          802.11w-protected) against one of the user's access points
        - an access point that is not the user's, announcing one of the user's names
          alongside other names (an evil twin answering many names)
        - a karma access point: KARMA_NAMES or more names, mostly in probe responses
        """
        now, seen = int(time.time()), self.data["attacks"]
        alerts = []

        def once(key, text, **details):
            old = seen.get(key)
            if old and now - old.get("alerted", 0) < ATTACK_REPEAT:
                seen[key] = {**old, "last_seen": now}
                return
            seen[key] = {**details, "first_seen": old["first_seen"] if old else now, "last_seen": now,
                         "alerted": now}
            alerts.append(text)

        for k in kicks:
            # test_pmf spoofs one of our own APs as the source; never let our own
            # deliberate 1-10 frame test masquerade as an attacker.
            if k["source"] in own_bssids:
                continue
            if (k["bssid"] in own_bssids and k["frames"] >= KICK_FLOOD
                    and k["protected"] * 2 < k["frames"]):
                name = k["ssid"] or k["bssid"]
                to_all = f", {k['broadcast']} to every device" if k["broadcast"] else ""
                once(f"kick/{k['bssid']}/{k['source']}",
                     f"Deauth attack on {name} ({k['band']}): {k['frames']} {k['kind']} frames from "
                     f"{k['source']}{to_all}", kind="kick", bssid=k["bssid"], source=k["source"])
        for m in multis:
            if m["bssid"] in own_bssids:
                continue
            mine = [s for s in m["ssids"] if s in watched]
            if mine:
                once(f"twin/{m['bssid']}",
                     f"Fake access point {m['bssid']} announces your network {mine[0]} and "
                     f"{m['names_total'] - 1} other name(s)", kind="twin", bssid=m["bssid"])
            elif m["names_total"] >= KARMA_NAMES and m["probe_responses"] > m["beacons"]:
                once(f"karma/{m['bssid']}",
                     f"Karma access point {m['bssid']} ({m['band']}, {m['rssi']} dBm) answers "
                     f"{m['names_total']} network names", kind="karma", bssid=m["bssid"])
        self._save()
        return alerts

    def update_twins(self, aps, watched, own):
        """An access point announcing a watched network name that is not one of the user's
        own addresses is an evil twin, alerted at most once per 6 hours (except the very
        first time any name is recorded, which just learns the neighbourhood).
        Returns alert strings."""
        seen, now = self.data["twins"], int(time.time())
        first = not seen
        alerts = []
        for ap in aps:
            if ap["ssid"] in watched and ap["bssid"] not in own:
                key = f"{ap['bssid']}/{ap['ssid']}"
                old = seen.get(key)
                alert = not first and (not old or now - old.get("alerted", 0) >= ATTACK_REPEAT)
                if alert:
                    alerts.append(f"Evil twin: {ap['ssid']} announced by {ap['bssid']} "
                                  f"(channel {ap['channel']}, {ap['rssi']} dBm)")
                seen[key] = {"first_seen": old["first_seen"] if old else now, "last_seen": now,
                             "alerted": now if alert else (old.get("alerted", 0) if old else 0)}
        self._save()
        return alerts

    def update_hidden(self, learned):
        """Names of hidden networks learned passively. Returns those never learned before."""
        seen = self.data["hidden"]
        now, new = int(time.time()), []
        for h in learned:
            old = seen.get(h["bssid"])
            if not old or old.get("ssid") != h["ssid"]:
                new.append(h)
            seen[h["bssid"]] = {"ssid": h["ssid"], "channel": h["channel"],
                                "rssi": h["rssi"], "first_seen": old["first_seen"] if old else now,
                                "last_seen": now}
            ap = self.data["wifi"].get(h["bssid"])
            if ap and not ap["ssid"]:  # scan_wifi saw it hidden: now it has a name
                ap["ssid"] = h["ssid"]
        self._save()
        return new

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
