# Decoders for sensors and trackers that are rarely in range. ble_decode imports this file on demand.
#
# Checked only against published examples, none of these devices was in range so far.

from struct import unpack_from
from ubinascii import hexlify

import store

# BTHome v2 object: (value size, divisor, signed, unit). Objects without a unit are only skipped.
BTHOME = {
    0x00: (1, 1, 0, ""), 0x01: (1, 1, 0, "% bat."), 0x02: (2, 100, 1, "°C"), 0x03: (2, 100, 0, "% vlhkost"),
    0x04: (3, 100, 0, "hPa"), 0x05: (3, 100, 0, "lx"), 0x06: (2, 100, 0, "kg"), 0x08: (2, 100, 1, "°C r.b."),
    0x09: (1, 1, 0, "x"), 0x0A: (3, 1000, 0, "kWh"), 0x0B: (3, 100, 0, "W"), 0x0C: (2, 1000, 0, "V"),
    0x0D: (2, 1, 0, "PM2.5"), 0x0E: (2, 1, 0, "PM10"), 0x12: (2, 1, 0, "ppm CO2"), 0x13: (2, 1, 0, "TVOC"),
    0x14: (2, 100, 0, "% půda"), 0x1A: (1, 1, 0, "dveře"), 0x21: (1, 1, 0, "pohyb"), 0x2D: (1, 1, 0, "okno"),
    0x2E: (1, 1, 0, "% vlhkost"), 0x2F: (1, 1, 0, "% půda"), 0x3A: (1, 1, 0, "tlačítko"), 0x43: (2, 1000, 0, "A"),
    0x45: (2, 10, 1, "°C"), 0x4A: (2, 10, 0, "V"),
}
TAG_STATE = ("", "krátce bez majitele", "bez majitele", "den bez majitele", "spárovaný", "u majitele", "u majitele")


def _hex(raw):
    return hexlify(raw).decode()


def _number(raw, signed):
    value = 0
    for byte in reversed(raw):
        value = value << 8 | byte
    if signed and raw[-1] & 0x80:
        value -= 1 << 8 * len(raw)
    return value


def _bthome(val):
    if val[2] & 1:
        return "BTHome", "", "šifrováno"
    out = []
    i = 3
    while i < len(val) and val[i] in BTHOME:
        size, divisor, signed, unit = BTHOME[val[i]]
        raw = val[i + 1 : i + 1 + size]
        if len(raw) < size:
            break
        if unit:
            number = _number(raw, signed)
            out.append("%s %s" % (number if divisor == 1 else "%.1f" % (number / divisor), unit))
        i += 1 + size
    return "BTHome", "", " ".join(out)


def _ruuvi(val):
    if val[2] != 5 or len(val) < 26:
        return "Ruuvi", "", ""
    temperature, humidity, pressure = unpack_from(">hHH", val, 3)
    out = []
    if temperature != -32768:
        out.append("%.1f °C" % (temperature / 200))
    if humidity != 65535:
        out.append("%.0f %% vlhkost" % (humidity / 400))
    if pressure != 65535:
        out.append("%.0f hPa" % ((pressure + 50000) / 100))
    return "Ruuvi", "RU:" + _hex(val[20:26]), " ".join(out)


def _xiaomi(val):
    control = val[2] | val[3] << 8
    product = val[4] | val[5] << 8
    detail = "model %04x" % product
    stable = ""
    i = 7
    if control & 0x10:
        stable = "MI:" + _hex(bytes(reversed(val[i : i + 6])))
        i += 6
    if control & 0x20:
        i += 1
    if control & 0x08:
        return "Xiaomi", stable, detail + ", šifrováno"
    if control & 0x40 and i + 2 < len(val):
        kind = val[i] | val[i + 1] << 8
        data = val[i + 3 : i + 3 + val[i + 2]]
        if kind in (0x1004, 0x100D) and len(data) >= 2:
            detail += " %.1f °C" % (_number(data[:2], 1) / 10)
        if kind in (0x1006, 0x100D) and len(data) >= 2:
            detail += " %.0f %% vlhkost" % (_number(data[-2:], 0) / 10)
        if kind == 0x100A and data:
            detail += " %d %% bat." % data[0]
    return "Xiaomi", stable, detail


def _smarttag(uuid, val):
    if uuid == 0xFD59:
        return "SmartTag", "", "neregistrovaný"
    state = val[2] & 7
    detail = TAG_STATE[state] if state < 7 else ""
    if len(val) > 14:
        detail += ", baterie " + ("kritická", "slabá", "střední", "plná")[val[14] & 3]
    return "SmartTag", "", detail


def _eddystone(val):
    frame = val[2]
    if frame in (0x40, 0x41):
        return "Find Hub", "", "bez majitele" if frame == 0x41 else ""
    if frame == 0x00 and len(val) >= 20:
        return "Eddystone", "ED:" + _hex(val[4:20]), "UID"
    if frame == 0x10 and len(val) > 5:
        scheme = ("http://www.", "https://www.", "http://", "https://")[val[4] & 3]
        return "Eddystone", "", scheme + store.clean(store.to_text(val[5:]), 20)
    return "Eddystone", "", {0x20: "TLM", 0x30: "EID"}.get(frame, "rámec %02x" % frame)


def _drone(val):
    """Open Drone ID: application code 0x0D, counter, then one message of 25 bytes."""
    if len(val) < 6 or val[2] != 0x0D:
        return "Drone ID", "", ""
    kind = val[4] >> 4
    if kind == 0:
        serial = store.clean(store.to_text(val[6:26]).split("\0")[0], 20)
        return "Drone ID", "UAS:" + serial if serial else "", serial
    if kind == 1 and len(val) >= 17:
        lat, lon = unpack_from("<ii", val, 9)
        return "Drone ID", "", "%.5f, %.5f" % (lat / 1e7, lon / 1e7)
    return "Drone ID", "", ""


def decode(code, val):
    """Returns (kind, stable ID, detail). val starts with the UUID or the company number."""
    if len(val) < 6:
        return "", "", ""
    if code == 0xFCD2:
        return _bthome(val)
    if code == 0x0499:
        return _ruuvi(val)
    if code == 0xFE95:
        return _xiaomi(val)
    if code in (0xFD59, 0xFD5A):
        return _smarttag(code, val)
    if code == 0xFEAA:
        return _eddystone(val)
    if code == 0xFFFA:
        return _drone(val)
    return "Tile", "", ""
