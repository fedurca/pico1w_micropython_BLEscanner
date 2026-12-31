#!/usr/bin/env python3
"""Run the firmware logic for several days with a recording played again and again.

    python3 tests/simulate.py tests/data/raw23.pcap --days 3

Changing addresses are different in every round, permanent ones stay. A device that is there from the
beginning to the end of the recording goes on in the next round, so its group lives for days as in reality.
It prints the size of the CSV files and how far back the history reaches.
"""

import argparse
import collections
import sys

import shim

sys.path.insert(0, shim.ROOT)
import replay  # noqa: E402
import usb_logger  # noqa: E402


def survey(packets, length):
    """Returns (changing addresses, {first address of a device that is always there: its last address})."""
    changing = {p[4] for p in packets if p[1] and p[4][0] < 0xC0}
    identity, _, _, events = replay.replay(packets)
    seen = replay.survey(packets)
    changing |= {p[4] for p in packets if p[1] and seen[p[4].hex(":")].kind in identity.CHANGING}
    group = replay.grouping(events)
    devices = collections.defaultdict(list)
    for addr in changing:
        mac = addr.hex(":")
        devices[group.get(mac, mac)].append((seen[mac], addr))
    lasting = {}
    for found in devices.values():
        first = min(found, key=lambda item: item[0].first)
        last = max(found, key=lambda item: item[0].last)
        if first[0].first < 60 and last[0].last > length - 60:
            lasting[first[1]] = last[1]
    print("%d changing addresses, %d devices, %d of them always there" % (len(changing), len(devices), len(lasting)))
    return changing, lasting


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcap")
    parser.add_argument("--days", type=float, default=3)
    parser.add_argument("--keep", type=int, default=5, help="use only every n-th packet, to be faster")
    args = parser.parse_args()
    packets = list(usb_logger.read_pcap(args.pcap))
    begin = packets[0][0]
    length = int(packets[-1][0] - begin) + 1
    changing, lasting = survey(packets, length)
    packets = packets[:: args.keep]
    shim.flash()
    store = shim.power_on()
    import app
    import identity
    import people

    people.load()
    identity.load()
    store.set_time(1790000000, "client")
    biggest = 0
    written = collections.Counter()
    replace, append = store.replace, store.append

    def counted_replace(path, rows):
        replace(path, rows)
        written[path[:8]] += 1

    def counted_append(path, header, rows, limit=0):
        append(path, header, rows, limit)
        written[path[:8]] += 1

    store.replace, store.append = counted_replace, counted_append
    base = 0
    turn = 0
    names = {}
    report = 0
    while base < args.days * 86400:
        salt = bytes((turn >> 8 & 255, turn & 255))
        names = {
            addr: names.get(lasting.get(addr)) or addr[:1] + bytes(a ^ b for a, b in zip(addr[1:3], salt)) + addr[3:]
            for addr in changing
        }
        for when, addr_type, adv_type, rssi, addr, payload in packets:
            at = base + when - begin
            while at >= store.up + 1:
                shim.clock["ms"] = 1000 + (store.up + 1) * 1000
                store.tick()
                identity.tick()
                identity.arrivals.clear()
                if store.up % app.HISTORY_S == 0:
                    store.add_history(identity.history())
                if store.up % app.SAVE_S == 0:
                    identity.save()
                    biggest = max(biggest, sum(size for _, size in store.csv_files()))
            addr = names.get(addr, addr)
            shim.clock["ms"] = 1000 + int(at * 1000)
            identity.touch(addr_type, addr, adv_type, rssi, payload, shim.time.ticks_ms())
        base += length
        turn += 1
        if base >= report:
            report += 21600
            files = store.csv_files()
            first = next((name for name, _ in files if name.startswith("csv_hist_")), None)
            rows = list(store.table(first)) if first else []
            reach = (store.up - int(rows[0]["uptime_s"])) / 86400 if rows else 0
            followed = sum(1 for g in identity.groups.values() if g[identity._GDEV])
            print("day %.1f: CSV %d B (most %d), flash free %d %%, history %.2f days, devices %d in registry, groups %d (%d followed), last G%d, error: %s" % (
                store.up / 86400, sum(size for _, size in files), biggest, 100 * store.space()[0] // store.space()[1], reach, identity.next_dev - 1,
                len(identity.groups), followed, identity.next_group - 1, store.last_error or "-"), flush=True)
    print("writes per day:", {key: round(count / args.days) for key, count in written.items()})
    print("files:", store.csv_files())


if __name__ == "__main__":
    main()
