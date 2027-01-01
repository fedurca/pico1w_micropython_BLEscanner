# Table of the devices in range, grouping of changing addresses and rows for the history.
#
# Phones change their address about every 15 minutes. Two addresses are joined only when there is one
# explanation: the old one went silent just before the new one appeared, their packets have the same
# shape and similar strength, and no other pair fits. When the old address is heard again, the
# group is split. Content that only one device can send under two addresses joins them at once.

import time
from ubinascii import hexlify, unhexlify

from micropython import const

import ble_decode
import people
import store

CAPACITY = 96

# A device is a list, which takes a third of the RAM of a dict. Uptimes are seconds of the boot.
_ADDR = const(0)
_TYPE = const(1)  # 0 public, 1 random
_NAME = const(2)
_VENDOR = const(3)
_KIND = const(4)
_STABLE = const(5)
_ADV = const(6)
_RSP = const(7)
_RSSI = const(8)
_BEST = const(9)
_PACKETS = const(10)
_BYTES = const(11)
_FBOOT = const(12)
_FUP = const(13)
_LBOOT = const(14)
_LUP = const(15)
_RING = const(16)  # last 16 signal strengths, one per 10 s
_RING_UP = const(17)
_AVG = const(18)  # smoothed signal strength * 16
_GAP = const(19)  # smoothed milliseconds between packets
_ROT = const(20)  # the address changes
_SHAPES = const(21)  # last three shapes of the packets
_FMS = const(22)  # ticks of the first packet
_NEAR = const(23)
_HAND = const(24)
_CHECK = const(25)  # uptime when to look for the previous address, 0 = done
_GID = const(26)  # group number, 0 = none
_GEN = const(27)  # order of the address in the group
_DEV = const(28)  # number in csv_devices.py, 0 = none
_WINDOW = const(29)  # packets, sum, minimum and maximum of RSSI since the last history row
_LABEL = const(30)
_PID = const(31)
_WATCH = const(32)  # alert keys of the device and of its person
_LMS = const(33)  # ticks of the last packet
_INFO = const(34)  # what the last packet says: battery, state, model

# A group is a list too. Totals belong to addresses that are no longer in the table.
_TOP = const(0)  # newest generation
_GDEV = const(1)
_CONF = const(2)
_GWINDOW = const(3)
_GPACKETS = const(4)
_GBYTES = const(5)
_GFBOOT = const(6)
_GFUP = const(7)
_GCOUNT = const(8)

_CHECK_S = const(60)
_MAX_DB = const(10 * 16)
_MAX_GAP = const(10000)
_MIN_PACKETS = const(4)
_STAY_S = const(900)
_CHAIN_S = const(1800)
_KEEP = const(1 << 28)
_LOG_SIZE = const(16384)
_REGISTRY_SIZE = const(16384)

COLS = (
    "id", "label", "person", "name", "vendor", "kind", "stable", "detail", "presence", "rssi", "best", "hist",
    "packets", "bytes", "first", "last", "macs", "count", "conf", "type", "alert", "dev",
)
CAPTURE_HEADER = (
    "first_seen_utc,last_seen_utc,first_boot,first_uptime,last_boot,last_uptime,dev_id,addr_type,name,label,person,"
    "vendor,kind,stable_id,info,rssi,best_rssi,packets,bytes,group,generation,group_conf,dev,rssi_hist,adv_hex,rsp_hex\n"
)
# prev is the address where the group starts, or the group from which this address or its whole group came.
GROUPS_HEADER = "boot,uptime_s,event,group,mac,prev,conf,rssi_delta\n"
DEVICES_HEADER = "dev,id,vendor,kind,name,first_boot,first_uptime\n"
# Trackers and earphones change even a static random address.
CHANGING = ("FindMy", "AirTag", "FindMy tag", "AirPods", "Tracker", "SmartTag", "Find Hub")

devices = {}  # address -> device
groups = {}  # group number -> group
others = {}  # kind -> [packets, addresses] of devices that left the table since the last hourly row
events = []  # lines for csv_groups.py
arrivals = []  # alert keys that have just arrived
closed = []  # history rows of devices that left the table
next_group = 1
next_dev = 1
_quarter = 0


def mac(addr):
    return hexlify(addr, ":").decode()


def _signed(byte):
    return byte - 256 if byte > 127 else byte


def _window():
    return [0, 0, 0, -128]


# --- packets ---


def touch(addr_type, addr, adv_type, rssi, payload, ticks):
    """Process one packet. ticks is time.ticks_ms() from the moment of the reception."""
    up = store.up
    r = devices.get(addr)
    if r is None:
        r = _add(addr_type, addr, rssi)
        r[_FMS] = ticks
    elif r[_LBOOT] != store.boot:
        r[_LBOOT] = store.boot
        r[_RING_UP] = up
    elif up - r[_LUP] < 600:
        gap = time.ticks_diff(ticks, r[_LMS])
        r[_GAP] += (gap - r[_GAP]) >> 3 if r[_GAP] else gap
    r[_LMS] = ticks
    r[_LUP] = up
    r[_PACKETS] += 1
    r[_BYTES] += len(payload)
    r[_RSSI] = rssi
    r[_AVG] += ((rssi << 4) - r[_AVG]) >> 3
    if rssi > r[_BEST]:
        r[_BEST] = rssi
    if up - r[_RING_UP] >= 10:
        r[_RING_UP] = up
        r[_RING] = r[_RING][-15:] + bytes(((r[_AVG] >> 4) & 255,))
    w = r[_WINDOW]
    w[0] += 1
    w[1] += rssi
    if rssi < w[2]:
        w[2] = rssi
    if rssi > w[3]:
        w[3] = rssi
    slot = _RSP if adv_type == 4 else _ADV
    if r[slot] != payload:
        r[slot] = payload
        _learn(r, adv_type == 4, payload)
    gid = r[_GID]
    if gid and r[_GEN] < groups[gid][_TOP]:
        _split(gid, r)
    for key in r[_WATCH]:
        if people.heard(key):
            arrivals.append(key)


def _add(addr_type, addr, rssi):
    if len(devices) >= CAPACITY:
        _evict()
    boot = store.boot
    up = store.up
    r = [
        addr, addr_type, "", "", "", "", b"", b"", rssi, rssi, 0, 0, boot, up, boot, up,
        bytes((rssi & 255,)), up, rssi << 4, 0, addr_type == 1 and addr[0] < 0xC0, (), 0, 0, 0,
        up + _CHECK_S, 0, 0, 0, _window(), "", "", (), 0, "",
    ]
    if addr_type and addr[0] >> 6 == 1:
        r[_STABLE] = people.resolve(addr)
    devices[addr] = r
    if r[_STABLE]:
        _join_same(r)
    _bind(r)
    return r


def _learn(r, response, payload):
    """The content has changed: update what is known about the device."""
    name, vendor, kind, stable, info, fp, links = ble_decode.decode(payload)
    if name:
        r[_NAME] = store.clean(name, 32)
    if response:
        # The scan response fills the gaps, the kind comes from the advertisement.
        r[_VENDOR] = r[_VENDOR] or vendor
        r[_KIND] = r[_KIND] or kind
        return
    r[_VENDOR] = vendor or r[_VENDOR]
    r[_INFO] = info
    # AirTag 2 alternates two formats and only one of them says that it is an AirTag.
    if kind and not (kind == "FindMy tag" and r[_KIND] == "AirTag"):
        r[_KIND] = kind
    if fp and fp not in r[_SHAPES]:
        r[_SHAPES] = r[_SHAPES][-2:] + (fp,)
    if r[_TYPE]:
        r[_ROT] = r[_ADDR][0] < 0xC0 or kind in CHANGING
    if links[0]:
        r[_NEAR] = links[0]
    if links[1]:
        r[_HAND] = links[1]
    new_id = stable and stable != r[_STABLE] and not r[_STABLE].startswith("IRK:")
    if new_id:
        r[_STABLE] = stable
        _bind(r)
    if r[_ROT] and (new_id or links[0] or links[1]):
        _join_same(r)


def _evict():
    """Drop the device that has been silent for the longest time.

    Permanent addresses may be silent eight times longer. Named and watched devices always stay. After
    a restart, the devices heard just before it stay the longest, because they are most likely still here.
    """
    victim = None
    worst = -1 << 29
    for r in devices.values():
        age = store.up - r[_LUP]
        if r[_LBOOT] != store.boot:
            age = (1 << 24) + (min(store.boot - r[_LBOOT], 99) << 20) - r[_LUP]
        if r[_LABEL] or r[_PID] or r[_WATCH]:
            age -= _KEEP
        elif not r[_ROT]:
            age >>= 3
        if age > worst:
            worst = age
            victim = r
    del devices[victim[_ADDR]]
    gid = victim[_GID]
    w = victim[_WINDOW]
    if gid:
        g = groups[gid]
        g[_GPACKETS] += victim[_PACKETS]
        g[_GBYTES] += victim[_BYTES]
        g[_GCOUNT] += 1
        if (victim[_FBOOT], victim[_FUP]) < (g[_GFBOOT], g[_GFUP]):
            g[_GFBOOT] = victim[_FBOOT]
            g[_GFUP] = victim[_FUP]
        if any(r[_GID] == gid for r in devices.values()):
            return
        del groups[gid]
    dev = g[_GDEV] if gid else victim[_DEV]
    if dev:
        if w[0] and len(closed) < 60:
            closed.append(_history_row(dev, w, 1))
    elif w[0]:
        count = others.setdefault(victim[_KIND] or "?", [0, 0])
        count[0] += w[0]
        count[1] += 1


# --- names, labels and persons ---


def idents(r):
    """Every ID under which a label, a person or an alert can be stored for this device."""
    out = ["BLE:" + mac(r[_ADDR])]
    if r[_STABLE]:
        out.append(r[_STABLE])
    if r[_GID]:
        out.append("G%d" % r[_GID])
    return out


def _bind(r):
    """Remember the label, the person and the alert, so they are not searched for in every packet."""
    label = pid = ""
    watch = []
    for key in idents(r):
        label = people.labels.get(key, label)
        pid = people.owner.get(key, pid)
        if key in people.alerts:
            watch.append(key)
    if pid in people.alerts:
        watch.append(pid)
    r[_LABEL] = label
    r[_PID] = pid
    r[_WATCH] = tuple(watch)


def bind_all():
    for r in devices.values():
        _bind(r)


def find(row_id):
    """Devices that belong to a row of the table."""
    if row_id.startswith("G"):
        return [r for r in devices.values() if "G%d" % r[_GID] == row_id]
    try:
        r = devices.get(unhexlify(row_id[4:].replace(":", "")))
    except ValueError:
        r = None
    return [r] if r else []


def target(row_id):
    """Address type, address and name of the device heard last in a row, or None."""
    found = find(row_id)
    if not found:
        return None
    r = max(found, key=lambda o: (o[_LBOOT], o[_LUP]))
    return r[_TYPE], r[_ADDR], r[_LABEL] or r[_NAME]


def used_boots():
    """Boots whose start the web needs to show the times in the table."""
    out = {store.boot}
    for r in devices.values():
        out.add(r[_FBOOT])
        out.add(r[_LBOOT])
    for g in groups.values():
        out.add(g[_GFBOOT])
    return out


def resolve_all():
    """The keys have changed: look again whose addresses are in the table."""
    for r in devices.values():
        if r[_TYPE] and r[_ADDR][0] >> 6 == 1:
            name = people.resolve(r[_ADDR])
            if name or r[_STABLE].startswith("IRK:"):
                r[_STABLE] = name
            if name:
                _join_same(r)
    bind_all()


def clear():
    """Forget all devices. Labels, persons and the history stay."""
    for table in (devices, groups, others, events, closed):
        table.clear()


def durable(found):
    """The ident that lasts longest. An anonymous device gets a group, so that it can be followed."""
    for r in found:
        if r[_STABLE]:
            return r[_STABLE]
    r = found[0]
    if not r[_ROT]:
        return "BLE:" + mac(r[_ADDR])
    if not r[_GID]:
        _new_group(r)
        _event("new", r, "", 100, "")
    return "G%d" % r[_GID]


# --- groups ---


def _part(r, conf):
    """Group of the device and its members. A lone device gets a group that has no number yet."""
    gid = r[_GID]
    if gid:
        return groups[gid], [o for o in devices.values() if o[_GID] == gid]
    return [0, r[_DEV], conf, r[_WINDOW], 0, 0, r[_FBOOT], r[_FUP], 0], [r]


def _new_group(r, conf=100):
    global next_group
    groups[next_group] = _part(r, conf)[0]
    r[_GID] = next_group
    next_group += 1
    return r[_GID]


def _event(name, r, previous, conf, delta):
    if len(events) < 100:
        events.append("%d,%d,%s,%s,%s,%s,%s,%s\n" % (
            store.boot, store.up, name, "G%d" % r[_GID] if r[_GID] else "", mac(r[_ADDR]), previous, conf, delta))


def _older(a, b):
    """The lower of two numbers, 0 means none."""
    return min(a or b, b or a)


def _join(old, new, conf, together):
    """Put two devices and everything already joined to them into one group.

    together: they transmit at the same time, so none of them is a later address of the other.
    The group that is known longer keeps its number.
    """
    global next_group
    first = old[_GID]
    second = new[_GID]
    if first and first == second:
        return
    g, parts = _part(old, conf)
    h, added = _part(new, conf)
    gid = _older(first, second)
    if not gid:
        gid = next_group
        next_group += 1
    if together:
        top = max(g[_TOP], h[_TOP])
        for r in parts:
            r[_GEN] += top - g[_TOP]
        shift = top - h[_TOP]
    else:
        shift = g[_TOP] + 1 - min(r[_GEN] for r in added)
        top = h[_TOP] + shift
    for r in added:
        r[_GEN] += shift
        r[_CHECK] = 0
    g[_TOP] = top
    g[_GDEV] = _older(g[_GDEV], h[_GDEV])
    g[_CONF] = min(g[_CONF], h[_CONF], conf)
    w = g[_GWINDOW]
    v = h[_GWINDOW]
    w[0] += v[0]
    w[1] += v[1]
    w[2] = min(w[2], v[2])
    w[3] = max(w[3], v[3])
    g[_GPACKETS] += h[_GPACKETS]
    g[_GBYTES] += h[_GBYTES]
    g[_GCOUNT] += h[_GCOUNT]
    if (h[_GFBOOT], h[_GFUP]) < (g[_GFBOOT], g[_GFUP]):
        g[_GFBOOT] = h[_GFBOOT]
        g[_GFUP] = h[_GFUP]
    groups[gid] = g
    previous = "" if first else mac(old[_ADDR])
    if first and second:
        previous = "G%d" % max(first, second)
        del groups[max(first, second)]
        people.move(previous, "G%d" % gid)
    for r in parts + added:
        r[_GID] = gid
        r[_WINDOW] = w
    for r in parts + added:
        _bind(r)
    _event("join", new, previous, conf, (new[_AVG] - old[_AVG]) >> 4)


def _split(gid, back):
    """An older address is heard again, so the newer ones are another device."""
    g = groups[gid]
    newer = [r for r in devices.values() if r[_GID] == gid and r[_GEN] > back[_GEN]]
    newer.sort(key=lambda r: r[_GEN])
    # Addresses with the same generation transmit together, so the numbers are only shifted.
    shift = newer[0][_GEN] if newer else 0
    g[_TOP] = back[_GEN]
    g[_GDEV] = 0  # both parts look for their number in csv_devices.py again
    window = _window()
    for r in newer:
        r[_GID] = r[_DEV] = 0
        r[_GEN] -= shift
        r[_WINDOW] = window
    if len(newer) > 1:
        new_gid = _new_group(newer[0], g[_CONF])
        h = groups[new_gid]
        h[_TOP] = newer[-1][_GEN]
        h[_GFBOOT], h[_GFUP] = min((r[_FBOOT], r[_FUP]) for r in newer)
        for r in newer:
            r[_GID] = new_gid
    for r in newer:
        _bind(r)
        _event("split", r, "G%d" % gid, "", "")


def _join_same(r):
    """Join devices that send the same content or the same stable ID under different addresses."""
    for o in devices.values():
        if o is r or not o[_ROT] or o[_LBOOT] != store.boot or (o[_GID] and o[_GID] == r[_GID]):
            continue
        if (
            (r[_STABLE] and o[_STABLE] == r[_STABLE])
            or (r[_NEAR] and o[_NEAR] == r[_NEAR])
            or (r[_HAND] and o[_HAND] == r[_HAND])
        ):
            _join(o, r, 95, store.up - o[_LUP] <= _CHECK_S)
            return


def _follows(old, new):
    """Whether new can be the next address of old."""
    boot = store.boot
    if old is new or not old[_ROT] or not new[_ROT] or not any(fp in old[_SHAPES] for fp in new[_SHAPES]):
        return False
    if old[_LBOOT] != boot or new[_FBOOT] != boot or old[_GAP] > _MAX_GAP or abs(new[_FUP] - old[_LUP]) > 60:
        return False
    if old[_PACKETS] < _MIN_PACKETS or new[_PACKETS] < _MIN_PACKETS or abs(old[_AVG] - new[_AVG]) > _MAX_DB:
        return False
    if old[_GAP] > 4 * new[_GAP] + 500 or new[_GAP] > 4 * old[_GAP] + 500:
        return False
    if old[_GID] and (old[_GID] == new[_GID] or old[_GEN] != groups[old[_GID]][_TOP]):
        return False
    return -100 <= time.ticks_diff(new[_FMS], old[_LMS]) <= max(1500, min(20000, 5 * old[_GAP]))


def _check(new):
    """The new address has been here for a minute. Find the one it replaced."""
    old = None
    for r in devices.values():
        if _follows(r, new):
            if old and not (r[_GID] and r[_GID] == old[_GID]):
                return
            old = r
    if old is None:
        return
    for r in devices.values():
        if r is not new and not (r[_GID] and (r[_GEN] > 0 or r[_GID] == new[_GID])) and _follows(old, r):
            return
    _join(old, new, 70, False)


def tick():
    """Call once a second."""
    people.settle()
    up = store.up
    for r in devices.values():
        if r[_CHECK] and up >= r[_CHECK]:
            r[_CHECK] = 0
            if r[_ROT] and r[_LBOOT] == store.boot:
                _check(r)


# --- history ---


def _history_row(dev, w, count):
    return "%d,%d,%s,%d,%d,%d,%d,%d\n" % (store.boot, store.up, dev, w[0], w[2], w[1] // w[0], w[3], count)


def _number(r, found):
    """Number of the device in csv_devices.py, or 0 when it is not worth following."""
    global next_dev
    gid = r[_GID]
    g = groups[gid] if gid else None
    dev = g[_GDEV] if g else r[_DEV]
    if dev:
        return dev
    stable = ""
    for o in found:
        stable = stable or o[_STABLE]
    if not (stable or r[_LABEL] or r[_PID] or r[_WATCH]):
        if r[_ROT] and not gid:
            return 0
        boot, up = min((o[_FBOOT], o[_FUP]) for o in found)
        if g:
            boot, up = min((boot, up), (g[_GFBOOT], g[_GFUP]))
        if boot == store.boot and store.up - up < (_CHAIN_S if r[_ROT] else _STAY_S):
            return 0
    ident = stable or ("G%d" % gid if gid else "BLE:" + mac(r[_ADDR]))
    for row in store.table(store.DEVICES):
        if row["id"] == ident:
            dev = int(row["dev"])
    if not dev:
        dev = next_dev
        next_dev += 1
        store.append(store.DEVICES, DEVICES_HEADER, ["%d,%s,%s,%s,%s,%d,%d\n" % (
            dev, ident, r[_VENDOR], r[_KIND], r[_NAME], r[_FBOOT], r[_FUP])])
        if store.size(store.DEVICES) > _REGISTRY_SIZE:
            store.replace(store.DEVICES, _registry())
    if g:
        g[_GDEV] = dev
    r[_DEV] = dev
    return dev


def _registry():
    """csv_devices.py with the last 200 groups. Permanent IDs and groups still in range always stay."""
    alive = [g[_GDEV] for g in groups.values()]
    yield DEVICES_HEADER
    for line in store.lines(store.DEVICES):
        dev, _, rest = line.partition(",")
        if dev != "dev" and (rest[:1] != "G" or int(dev) > next_dev - 200 or int(dev) in alive):
            yield line + "\n"


def _known(r):
    return not r[_ROT] or r[_STABLE] or r[_LABEL] or r[_PID] or r[_WATCH]


def history():
    """Rows for csv_hist. Known devices get one every time, anonymous groups once an hour, and the rest
    is only counted by kind once an hour. This way the history covers several days."""
    global _quarter
    rows = closed[:]
    closed.clear()
    _quarter = (_quarter + 1) & 3
    done = set()
    for r in list(devices.values()):
        gid = r[_GID]
        if gid in done:
            continue
        found = [r]
        if gid:
            done.add(gid)
            found = [o for o in devices.values() if o[_GID] == gid]
        w = r[_WINDOW]
        if not w[0] or (_quarter and not any(_known(o) for o in found)):
            continue
        dev = _number(r, found)
        if dev:
            rows.append(_history_row(dev, w, len(found)))
        elif _quarter:
            continue
        else:
            count = others.setdefault(r[_KIND] or "?", [0, 0])
            count[0] += w[0]
            count[1] += len(found)
        w[0] = w[1] = w[2] = 0
        w[3] = -128
    if not _quarter:
        for kind, count in others.items():
            rows.append("%d,%d,%s,%d,,,,%d\n" % (store.boot, store.up, store.clean(kind, 20), count[0], count[1]))
        others.clear()
    return rows


# --- views ---


def _presence(first_boot, first_up, r, packets):
    here = r[_LBOOT] == store.boot
    silent = store.up - r[_LUP] if here else 1 << 24
    if first_boot != store.boot:
        return "stálé" if silent < 900 else "občasné"
    span = r[_LUP] - first_up
    if span < 90 and packets < 12:
        return "krátké"
    if span < 180:
        return "průchod" if silent > 60 else "nové"
    if span < 600:
        return "nové" if silent < 180 else "průchod"
    ring = [_signed(b) for b in r[_RING]]
    mean = sum(ring) / len(ring)
    spread = (sum((v - mean) ** 2 for v in ring) / len(ring)) ** 0.5
    return "stálé" if silent < 180 and spread <= 8 else "občasné"


def rows(grouped):
    """Yield one list per device, or per group, in the order of COLS."""
    done = set()
    for r in list(devices.values()):
        gid = r[_GID]
        packets = r[_PACKETS]
        size = r[_BYTES]
        best = r[_BEST]
        first = (r[_FBOOT], r[_FUP])
        found = [r]
        count = 1
        row_id = "BLE:" + mac(r[_ADDR])
        stable = r[_STABLE]
        conf = 0 if r[_ROT] and not stable else 100
        if gid and gid in groups:
            conf = groups[gid][_CONF]
            if grouped:
                if gid in done:
                    continue
                done.add(gid)
                g = groups[gid]
                row_id = "G%d" % gid
                found = [o for o in devices.values() if o[_GID] == gid]
                found.sort(key=lambda o: (o[_LBOOT], o[_LUP]), reverse=True)
                r = found[0]
                packets = g[_GPACKETS] + sum(o[_PACKETS] for o in found)
                size = g[_GBYTES] + sum(o[_BYTES] for o in found)
                best = max(o[_BEST] for o in found)
                first = min([(g[_GFBOOT], g[_GFUP])] + [(o[_FBOOT], o[_FUP]) for o in found])
                count = g[_GCOUNT] + len(found)
                for o in found:
                    stable = stable or o[_STABLE]
        name = r[_NAME]
        for o in found:
            name = name or o[_NAME]
        kind = 0
        if r[_TYPE]:
            kind = (3, 2, 1, 1)[r[_ADDR][0] >> 6]
        yield [
            row_id, r[_LABEL], people.persons.get(r[_PID], ""), name, r[_VENDOR], r[_KIND], stable,
            r[_INFO], _presence(first[0], first[1], r, packets), r[_RSSI], best,
            [_signed(b) for b in r[_RING]], packets, size, first, (r[_LBOOT], r[_LUP]),
            " ".join(mac(o[_ADDR]) for o in found[:8]), count, conf, kind, 1 if r[_WATCH] else 0,
            groups[gid][_GDEV] if gid and gid in groups else r[_DEV],
        ]


# --- files ---


def _utc_text(boot, up):
    now = store.utc(boot, up)
    return "%04d-%02d-%02d %02d:%02d:%02d" % time.gmtime(now)[:6] if now else ""


def capture():
    """Lines of csv_capture.py."""
    yield CAPTURE_HEADER
    for r in list(devices.values()):
        g = groups.get(r[_GID])
        yield ",".join(str(value) for value in (
            _utc_text(r[_FBOOT], r[_FUP]), _utc_text(r[_LBOOT], r[_LUP]), r[_FBOOT], r[_FUP], r[_LBOOT], r[_LUP],
            "BLE:" + mac(r[_ADDR]), r[_TYPE], r[_NAME], r[_LABEL], people.persons.get(r[_PID], ""), r[_VENDOR], r[_KIND],
            r[_STABLE], store.clean(r[_INFO], 48), r[_RSSI], r[_BEST], r[_PACKETS], r[_BYTES],
            "G%d" % r[_GID] if g else "", r[_GEN], g[_CONF] if g else "", g[_GDEV] if g else r[_DEV],
            " ".join(str(_signed(b)) for b in r[_RING]), hexlify(r[_ADV]).decode(), hexlify(r[_RSP]).decode(),
        )) + "\n"


def _load_row(row, grouped):
    addr = unhexlify(row["dev_id"][4:].replace(":", ""))
    number = lambda key: int(float(row[key] or 0))
    # An address without a stored type counts as random, so it never passes for a permanent one.
    r = _add(number("addr_type") if row["addr_type"] else 1, addr, number("rssi"))
    r[_BEST] = number("best_rssi")
    r[_PACKETS] = number("packets")
    r[_BYTES] = number("bytes")
    r[_FBOOT] = number("first_boot")
    r[_FUP] = number("first_uptime")
    r[_LBOOT] = number("last_boot")
    r[_LUP] = number("last_uptime")
    r[_CHECK] = 0
    r[_RING] = bytes(int(v) & 255 for v in row["rssi_hist"].split()[-16:]) or r[_RING]
    for key, slot in (("adv_hex", _ADV), ("rsp_hex", _RSP)):
        payload = unhexlify(row[key])
        if payload:
            r[slot] = payload
            _learn(r, slot == _RSP, payload)
    r[_NAME] = r[_NAME] or row["name"]
    if not grouped:
        return
    # The last packet does not have to carry the stable ID. IRK keys may have changed, so they are always tried again.
    if not r[_STABLE] and not row["stable_id"].startswith("IRK:"):
        r[_STABLE] = row["stable_id"]
    r[_DEV] = number("dev")
    if row["group"]:
        gid = int(row["group"][1:])
        g = groups.get(gid)
        if g is None:
            g = groups[gid] = [0, r[_DEV], number("group_conf"), r[_WINDOW], 0, 0, r[_FBOOT], r[_FUP], 0]
        r[_GID] = gid
        r[_GEN] = number("generation")
        r[_WINDOW] = g[_GWINDOW]
        g[_TOP] = max(g[_TOP], r[_GEN])
        g[_GFBOOT], g[_GFUP] = min((g[_GFBOOT], g[_GFUP]), (r[_FBOOT], r[_FUP]))


def load():
    """Read the last saved table. Groups made by the older firmware were wrong and are not used."""
    global next_group, next_dev
    for row in store.table(store.CAPTURE):
        try:
            _load_row(row, "generation" in row)
        except (KeyError, ValueError) as exc:
            store.error("csv_capture", exc)
    top = max([0] + list(groups))
    names = list(people.labels) + list(people.owner) + list(people.alerts)
    for path in (store.GROUPS, store.DEVICES):
        for line in store.lines(path):
            names += line.split(",")[:4]
            top = max(top, _top(names))
            names = []
    next_group = max(top, _top(names)) + 1
    for row in store.table(store.DEVICES):
        next_dev = max(next_dev, int(row["dev"]) + 1)
    bind_all()


def _top(names):
    """The highest group number among the names."""
    return max([0] + [int(name[1:]) for name in names if name[:1] == "G" and name[1:].isdigit()])


def _newer_events(length):
    """csv_groups.py without the older half. Events of groups with a name stay twice as long."""
    skip = length // 2
    yield GROUPS_HEADER
    for line in store.lines(store.GROUPS):
        skip -= len(line) + 1
        parts = line.split(",")
        name = parts[3] if len(parts) > 3 else "group"
        named = length < 2 * _LOG_SIZE and (name in people.labels or name in people.owner or name in people.alerts)
        if name != "group" and (skip < 0 or named):
            yield line + "\n"


def save():
    """Write the table and the group events. Called every 10 minutes and before a restart."""
    store.replace(store.CAPTURE, capture())
    if events:
        store.append(store.GROUPS, GROUPS_HEADER, events)
        events.clear()
        length = store.size(store.GROUPS)
        if length > _LOG_SIZE:
            store.replace(store.GROUPS, _newer_events(length))
