#!/usr/bin/env python3
"""Evaluate a long run recorded by usb_logger.py: restarts, lost packets, RAM, CSV size and gaps.

    python3 tests/soak_report.py logs/wukong-*.jsonl
"""
import collections
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import usb_logger  # noqa: E402

states = []
for path in sorted(sys.argv[1:]):
    if path.endswith(".jsonl"):
        for line in open(path, encoding="utf-8"):
            try:
                states.append(json.loads(line))
            except ValueError:
                print("poskozeny radek v", path)
states.sort(key=lambda s: s["time"])
print("stavu", len(states), "od", time.ctime(states[0]["time"]), "do", time.ctime(states[-1]["time"]))

runs = []
for s in states:
    if not runs or s["boot"] != runs[-1][-1]["boot"] or s["uptime_s"] < runs[-1][-1]["uptime_s"]:
        runs.append([])
    runs[-1].append(s)
for run in runs:
    a, b = run[0], run[-1]
    packets = b["ble_pkt"] - a["ble_pkt"]
    lost = b["ble_dropped"] - a["ble_dropped"]
    print("boot %d: +%d az +%d s (%.1f h), paketu %d (%.0f/s), ztraceno %d (%.4f %%), chyb %d" % (
        a["boot"], a["uptime_s"], b["uptime_s"], (b["uptime_s"] - a["uptime_s"]) / 3600, packets,
        packets / max(1, b["uptime_s"] - a["uptime_s"]), lost, 100 * lost / max(1, packets + lost), b["ble_errors"]))
    drift = [s["utc"] - s["time"] for s in run if s["utc"]]
    if drift:
        print("   hodiny proti pocitaci: %+d az %+d s" % (min(drift), max(drift)))
gaps = [(b["time"] - a["time"], time.ctime(a["time"])) for a, b in zip(states, states[1:]) if b["time"] - a["time"] > 90]
print("mezery ve spojeni nad 90 s:", gaps or "zadne")
mem = [s["debug"]["mem"] for s in states]
print("RAM: nejmene %d, prvni %d, posledni %d; radku nejvic %d" % (min(mem), mem[0], mem[-1], max(len(s["rows"]) for s in states)))
if "fs_total" in states[-1]:
    print("volna flash nejmene %.1f %%" % min(100 * s["fs_free"] / s["fs_total"] for s in states if "fs_total" in s))
print("CSV nejvic %d z %d B" % (max(s["csv_bytes"] for s in states), states[-1]["csv_limit"]))
print("chyby:", collections.Counter(s["debug"]["err"] for s in states if s["debug"]["err"]) or "zadne")
for path in sorted(sys.argv[1:]):
    pcap = pathlib.Path(path).with_suffix(".pcap")
    if pcap.exists():
        count = 0
        last = biggest = None
        for packet in usb_logger.read_pcap(pcap):
            if last is not None:
                biggest = max(biggest or 0, packet[0] - last)
            last = packet[0]
            count += 1
        print("%s: %d paketu, %.1f MB, nejdelsi pauza %.1f s" % (pcap.name, count, pcap.stat().st_size / 1e6, biggest or 0))
