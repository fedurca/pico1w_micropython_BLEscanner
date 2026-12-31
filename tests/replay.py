#!/usr/bin/env python3
"""Replay a recording from usb_logger.py through the grouping and check the result.

    python3 tests/replay.py tests/data/raw23.pcap [-v]

Two addresses in one group must not transmit at the same time, unless their content shows that they
belong to one device. The check reads the raw packets, not the state of the firmware.
"""

import argparse
import collections
import statistics
import sys

import shim

sys.path.insert(0, shim.ROOT)
import usb_logger  # noqa: E402

OVERLAP_S = 3


class Seen:
    """What the recording says about one address."""

    def __init__(self, when):
        self.first = self.last = when
        self.rssi = []
        self.content = set()
        self.shapes = set()
        self.kind = ""


def replay(packets, **constants):
    """Feed the packets to identity.py second by second. Returns (identity, store, history rows, events)."""
    shim.flash()
    store = shim.power_on()
    import identity
    import people

    for name, value in constants.items():
        setattr(identity, name, value)
    people.load()
    identity.load()
    begin = packets[0][0]
    rows = []
    events = []
    for when, addr_type, adv_type, rssi, addr, payload in packets:
        while when - begin >= store.up + 1:
            shim.clock["ms"] = 1000 + (store.up + 1) * 1000
            store.tick()
            identity.tick()
            events += identity.events
            identity.events.clear()
            if store.up % 900 == 0:
                rows += identity.history()
        shim.clock["ms"] = 1000 + int((when - begin) * 1000)
        identity.touch(addr_type, addr, adv_type, rssi, payload, shim.time.ticks_ms())
    return identity, store, rows, [line.strip().split(",") for line in events]


def grouping(events):
    """Address -> group, as the events tell it."""
    group = {}
    for _, _, event, gid, mac, prev, _, _ in events:
        if event == "split":
            group[mac] = gid or mac
            continue
        for key in [key for key, value in group.items() if value == prev] or [prev] * (prev[:1] != "G"):
            if key:
                group[key] = gid
        group[mac] = gid
    return group


def survey(packets):
    import ble_decode

    begin = packets[0][0]
    seen = {}
    for when, addr_type, adv_type, rssi, addr, payload in packets:
        when -= begin
        s = seen.setdefault(addr.hex(":"), Seen(when))
        s.last = when
        s.rssi.append(rssi)
        if adv_type != 4:
            _, _, kind, stable, _, fp, links = ble_decode.decode(payload)
            s.kind = kind or s.kind
            s.content |= {stable, "near%d" % links[0], "hand%d" % links[1]} - {"", "near0", "hand0"}
            if fp:
                s.shapes.add(fp)
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcap")
    parser.add_argument("-v", action="store_true", help="print every join and every address that came or went")
    parser.add_argument("--set", action="append", default=[], metavar="NAME=VALUE", help="another value of a constant")
    args = parser.parse_args()
    packets = list(usb_logger.read_pcap(args.pcap))
    constants = {name: int(value) for name, _, value in (item.partition("=") for item in args.set)}
    identity, store, history, events = replay(packets, **constants)
    seen = survey(packets)
    length = packets[-1][0] - packets[0][0]
    print("%d packets, %d addresses, %.0f minutes" % (len(packets), len(seen), length / 60))

    if args.v:
        for i, (_, up, event, gid, mac, prev, conf, _) in enumerate(events):
            group = grouping(events[: i + 1])
            if event == "split":
                print("  %5s s split %s left %s, now %s" % (up, mac, prev, gid or "alone"))
                continue
            before = [seen[key] for key, value in group.items() if value == gid and key != mac] or [seen[mac]]
            a, b = max(before, key=lambda s: min(s.last, seen[mac].first)), seen[mac]
            print("  %5s s %s %s %s from %s conf %s, RSSI %d -> %d, gap %.1f s, %s" % (
                up, event, gid, mac, prev or "-", conf, statistics.mean(a.rssi), statistics.mean(b.rssi), b.first - a.last, b.kind))
    members = collections.defaultdict(list)
    for key, value in grouping(events).items():
        members[value].append(key)

    wrong = 0
    chains = 0
    for macs in members.values():
        if len(macs) < 2:
            continue
        chains += 1
        macs.sort(key=lambda m: seen[m].first)
        for i, a in enumerate(macs):
            for b in macs[i + 1 :]:
                overlap = min(seen[a].last, seen[b].last) - max(seen[a].first, seen[b].first)
                if overlap > OVERLAP_S and not seen[a].content & seen[b].content:
                    linked = any(seen[a].content & seen[m].content and seen[b].content & seen[m].content for m in macs)
                    if not linked:
                        wrong += 1
                        print("  WRONG %s %s: together for %.0f s with different content" % (a, b, overlap))
    count = collections.Counter(event[2] for event in events)
    print("groups %d, joins %d, splits %d, wrong pairs %d" % (chains, count["join"], count["split"], wrong))
    size = sum(len(line) for line in history)
    print("history: %d rows, %.0f B/hour" % (len(history), size / length * 3600))
    print("registry: %d devices, %d B" % (identity.next_dev - 1, store.size(store.DEVICES)))
    if args.v:
        print("came and went:")
        for mac, s in sorted(seen.items(), key=lambda item: item[1].first):
            if s.first > 30 or s.last < length - 60:
                print("  %6.1f - %6.1f s  %s %-14s n %4d  RSSI %4.0f  shapes %s" % (
                    s.first, s.last, mac, s.kind, len(s.rssi), statistics.mean(s.rssi), " ".join("%06x" % f for f in sorted(s.shapes))))


if __name__ == "__main__":
    main()
