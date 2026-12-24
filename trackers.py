"""Recognises Bluetooth item trackers from the data they broadcast."""

APPLE = b"\x4c\x00"
FIND_MY = 0x12
APPLE_KINDS = {0: "Apple device (Find My)", 1: "AirTag", 2: "Find My tag (other brand)", 3: "AirPods"}
SERVICES = {0xFEED: "Tile", 0xFEEC: "Tile", 0xFD84: "Tile", 0xFD5A: "Samsung SmartTag", 0xFE33: "Chipolo"}
GOOGLE, SHARED_STANDARD = 0xFEAA, 0xFCB2


def recognise(maker: bytes, service: bytes):
    """Returns {"kind", "away_from_owner"} or None. away_from_owner is None if unknown."""
    if maker[:2] == APPLE and len(maker) >= 5 and maker[2] == FIND_MY:
        # The long message is sent when the owner's devices have been out of range.
        return {"kind": APPLE_KINDS[(maker[4] >> 4) & 3], "away_from_owner": maker[3] == 0x19}
    if len(service) < 2:
        return None
    number, data = int.from_bytes(service[:2], "little"), service[2:]
    if number in SERVICES:
        return {"kind": SERVICES[number], "away_from_owner": None}
    if number == GOOGLE and data[:1] in (b"\x40", b"\x41"):  # other values are ordinary beacons
        return {"kind": "Google Find Hub tag", "away_from_owner": data[0] == 0x41}
    if number == SHARED_STANDARD:
        return {"kind": "Tracker (shared standard)",
                "away_from_owner": not data[1] & 1 if len(data) > 1 else None}
    return None
