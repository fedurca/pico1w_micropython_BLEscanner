# Decoding of BLE advertising payloads. No state is kept here.
#
# Rare sensors and trackers are in ble_extra.py, which takes RAM only after one of them shows up.
# Vendor names come from the Bluetooth SIG lists. Only 0xB5B5 (EcoFlow) is not registered there.

from ubinascii import hexlify

import store

VENDORS = {
    0x0006: "Microsoft",
    0x004C: "Apple",
    0x0059: "Nordic",
    0x0075: "Samsung",
    0x00E0: "Google",
    0x012D: "Sony",
    0x0171: "Amazon",
    0x01DA: "Logitech",
    0x038D: "Resmed",
    0x038F: "Xiaomi",
    0x048A: "Taelek",
    0x0499: "Ruuvi",
    0xB5B5: "EcoFlow",
}
SERVICES = {
    0x180D: ("", "Heart rate"),
    0x1812: ("", "HID"),
    0xFCB2: ("", "Tracker"),
    0xFCD2: ("", "BTHome"),
    0xFCF1: ("Google", "Google Presence"),
    0xFD59: ("Samsung", "SmartTag"),
    0xFD5A: ("Samsung", "SmartTag"),
    0xFD69: ("Samsung", "Galaxy offline"),
    0xFD82: ("Sony", "Sony"),
    0xFD84: ("Tile", "Tile"),
    0xFE2C: ("Google", "Fast Pair"),
    0xFE61: ("Logitech", "Logitech"),
    0xFE95: ("Xiaomi", "Xiaomi"),
    0xFE9F: ("Google", "Google FE9F"),
    0xFEAA: ("Google", "Eddystone"),
    0xFEEC: ("Tile", "Tile"),
    0xFEED: ("Tile", "Tile"),
    0xFEF3: ("Google", "Google Nearby"),
    0xFFFA: ("", "Drone ID"),
}
EXTRA = (0x0499, 0xFCD2, 0xFD59, 0xFD5A, 0xFD84, 0xFE95, 0xFEAA, 0xFEEC, 0xFEED, 0xFFFA)

# Type of an Apple block: (rank, kind). A packet can hold several blocks, the highest rank wins.
APPLE = {
    0x01: (1, "iOS app"),
    0x02: (9, "iBeacon"),
    0x03: (3, "AirPrint"),
    0x05: (3, "AirDrop"),
    0x06: (6, "HomeKit"),
    0x07: (8, "AirPods"),
    0x08: (2, "Siri"),
    0x09: (6, "AirPlay"),
    0x0A: (4, "AirPlay source"),
    0x0B: (4, "Apple Watch"),
    0x0C: (2, "Handoff"),
    0x0D: (4, "Hotspot"),
    0x0E: (4, "Hotspot"),
    0x0F: (4, "Nearby"),
    0x10: (5, "Nearby"),
    0x12: (7, "FindMy"),
}
# Bits 4 and 5 of the Find My status byte. AirTag 2 reports itself as an accessory.
FINDMY = ("FindMy", "AirTag", "FindMy tag", "AirPods")
BATTERY = ("plná", "střední", "slabá", "kritická")
ACTIONS = {3: "nečinný", 5: "hraje, zamčený", 7: "displej svítí", 9: "video", 10: "hodinky na ruce", 11: "používaný", 13: "v autě", 14: "hovor"}
AIRPODS = {
    0x0220: "AirPods 1",
    0x0F20: "AirPods 2",
    0x1320: "AirPods 3",
    0x1920: "AirPods 4",
    0x1B20: "AirPods 4 ANC",
    0x0E20: "AirPods Pro",
    0x1420: "AirPods Pro 2",
    0x2420: "AirPods Pro 2 USB-C",
    0x2720: "AirPods Pro 3",
    0x0A20: "AirPods Max",
    0x1F20: "AirPods Max USB-C",
}
WINDOWS = {1: "Xbox", 6: "iPhone", 7: "iPad", 8: "Android", 9: "Windows PC", 12: "Linux", 14: "Surface Hub", 15: "Windows notebook", 16: "Windows tablet"}


def _hex(raw):
    return hexlify(raw).decode()


def _mix(value, byte):
    """One step of a 24-bit hash. The result always fits a small int, so nothing is allocated."""
    return ((value << 5) ^ (value >> 19) ^ byte) & 0xFFFFFF


def _digest(raw):
    """Nonzero 24-bit hash of rotating content, used to match the same content under two addresses."""
    value = 0x5A5A5A
    for byte in raw:
        value = _mix(value, byte)
    return value or 1


def _findmy(status, separated):
    """Returns (kind, detail). The type of the tag is in bits 4 and 5, the battery in bits 6 and 7."""
    text = "bez majitele" if separated else "u majitele"
    return FINDMY[status >> 4 & 3], "%s, baterie %s" % (text, BATTERY[status >> 6])


def _airpods(body):
    """The long frame carries the model and the charge, the short one is fully encrypted."""
    if len(body) < 25 or body[0] != 1:
        return ""
    model = body[1] << 8 | body[2]
    levels = [body[4] >> 4, body[4] & 15, body[5] & 15]
    return "%s, baterie %s %%" % (AIRPODS.get(model, "model %04x" % model), "/".join("?" if v > 10 else str(v * 10) for v in levels))


def _apple(val, fp):
    """Read all blocks. Returns (kind, stable, detail, fp, links).

    While a phone sends Handoff, it leaves out the transmit power, so all such packets have the same
    fingerprint. The length of the Nearby block depends on what the phone is doing, so it does not count.
    """
    rank = 0
    kind = "Apple"
    stable = detail = ""
    links = [0, 0]
    i = 2
    while i + 1 < len(val):
        block = val[i]
        if block == 1:  # the overflow area of iOS apps has no length byte
            size = len(val) - i - 2
            body = b""
        else:
            size = val[i + 1]
            body = val[i + 2 : i + 2 + size]
            if len(body) < size:
                break
        i += 2 + size
        new_rank, new_kind = APPLE.get(block, (1, "Apple %02x" % block))
        text = ""
        if block == 0x10 and size >= 2:
            text = ACTIONS.get(body[0] & 15, "")
            if body[1] & 0x10 and size >= 5:
                links[0] = _digest(body[2:5])
        elif block == 0x0C:
            links[1] = _digest(body)
        elif block == 0x12 and size:
            new_kind, text = _findmy(body[0], size >= 25)
            fp = _mix(fp, body[0] >> 4)
        elif block == 0x07:
            text = _airpods(body)
            if text:
                # The left and the right one have their own addresses. Bit 5 tells them apart.
                fp = _mix(_mix(_mix(fp, body[1]), body[2]), body[3] & 0x20)
        elif block == 0x09 and size >= 6:
            text = "%d.%d.%d.%d" % tuple(body[2:6])
            stable = "IP:" + text
        elif block == 0x02 and size >= 21:
            place = (_hex(body[:16]), body[16] << 8 | body[17], body[18] << 8 | body[19])
            stable = "IB:%s:%d:%d" % place
            text = "%s %d/%d" % place
        fp = _mix(_mix(fp, block), 0 if block == 0x10 else size)
        if new_rank > rank:
            rank = new_rank
            kind = new_kind
            detail = text
    return kind, stable, detail, 0x0C if links[1] else fp, links


def _microsoft(val):
    """Returns (kind, detail, name). The PC name is sent only with sharing set to everyone nearby."""
    if len(val) < 6 or val[2] != 1:
        return ("Swift Pair" if len(val) > 2 and val[2] == 3 else "Microsoft"), "", ""
    kind = WINDOWS.get(val[3] & 31, "Windows")
    if not val[4] & 1:
        return kind, "", ""
    name = store.to_text(val[12:])
    if len(name) < 2 or any(ord(ch) < 32 for ch in name):
        name = ""
    return kind, "sdílení se všemi v okolí", name


def _ecoflow(val):
    serial = store.clean(store.to_text(val[3:19]), 16)
    return ("SN:" + serial if len(serial) >= 8 else ""), serial


def _fast_pair(val):
    """Returns the detail text. Three bytes after the UUID are the model ID in pairing mode."""
    if len(val) == 5:
        return "párování, model " + _hex(val[2:5])
    i = 3
    while i < len(val):
        size = val[i] >> 4
        if val[i] & 15 in (3, 4) and size == 3 and i + 3 < len(val):
            return "baterie %s %%" % "/".join("?" if v & 127 == 127 else str(v & 127) for v in val[i + 1 : i + 4])
        i += 1 + size
    return ""


def decode(payload):
    """Decode one payload into (name, vendor, kind, stable ID, detail, fingerprint, links).

    The fingerprint hashes only the shape of the payload, which a device keeps after it changes its
    address. It is 0 when the shape says nothing. The links are hashes of the Nearby and Handoff
    content: two addresses with the same one belong to one device.

    A payload can hold several blocks. A later one never erases what an earlier one has said.
    """
    name = vendor = kind = stable = detail = raw = ""
    links = (0, 0)
    fp = 0
    uuid = 0  # from service data, the first known one wins
    listed = 0  # from the list of services, used when the service data say nothing
    i = 0
    end = len(payload)
    while i + 1 < end:
        size = payload[i]
        if not size or i + size >= end:
            break
        ad = payload[i + 1]
        val = payload[i + 2 : i + 1 + size]
        i += 1 + size
        fp = _mix(fp, ad)
        if ad != 0xFF or val[:2] != b"\x4c\x00":
            fp = _mix(fp, size)
        if ad == 0x01 or ad == 0x0A:
            if val:
                fp = _mix(fp, val[0])
        elif ad == 0x08 or ad == 0x09:
            name = store.to_text(val) or name
        elif 0x02 <= ad <= 0x07:
            if ad <= 0x03 and size >= 3 and not listed:
                listed = val[0] | val[1] << 8
        elif ad == 0x16 and size >= 3:
            service = val[0] | val[1] << 8
            if not uuid or (uuid not in SERVICES and service in SERVICES):
                uuid = service
            fp = _mix(_mix(fp, val[0]), val[1])
            if service == 0xFE2C:
                detail = detail or _fast_pair(val)
            elif service == 0xFCB2 and size >= 5:
                fp = _mix(fp, val[2])
                text = "u majitele" if val[3] & 1 else "bez majitele"
                if val[2] == 1 and size >= 6:
                    vendor = "Apple"
                    tag, text = _findmy(val[4], not val[3] & 1)
                    fp = _mix(fp, val[4] >> 4)
                    kind = kind or tag
                elif val[2] == 2:
                    vendor = "Google"
                detail = detail or text
            elif service in EXTRA:
                import ble_extra

                new_kind, new_stable, text = ble_extra.decode(service, val)
                kind = new_kind or kind
                stable = new_stable or stable
                detail = detail or text
        elif ad == 0xFF and size >= 3:
            company = val[0] | val[1] << 8
            fp = _mix(_mix(fp, val[0]), val[1])
            vendor = VENDORS.get(company, "0x%04x" % company)
            if company == 0x004C:
                kind, new_stable, text, fp, links = _apple(val, fp)
                stable = new_stable or stable
                detail = text or detail
            elif company == 0x0006:
                kind, text, new_name = _microsoft(val)
                name = name or new_name
                detail = detail or text
                for byte in val[2:5]:
                    fp = _mix(fp, byte)
            elif company == 0xB5B5:
                new_stable, text = _ecoflow(val)
                stable = new_stable or stable
                detail = text or detail
            elif company in EXTRA:
                import ble_extra

                new_kind, new_stable, text = ble_extra.decode(company, val)
                kind = new_kind or kind
                stable = new_stable or stable
                detail = detail or text
            else:
                raw = _hex(val[2:12])
    if not uuid or (uuid not in SERVICES and listed in SERVICES):
        uuid = listed
    if uuid:
        known = SERVICES.get(uuid)
        if known:
            vendor = vendor or known[0]
            kind = kind or known[1]
        else:
            kind = kind or vendor or "UUID %04x" % uuid
    return name, vendor, kind or vendor, stable, detail or raw, fp, links
