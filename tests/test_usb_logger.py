"""PCAP writer: round trip, clock mapping and a check with the real Wireshark dissector."""

import base64
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import usb_logger as u

NEARBY = bytes.fromhex("02011a020a0c0bff4c001006031985dd0278")
PACKETS = [
    (1000, 1, 0, -74, bytes.fromhex("5409de6513e5"), NEARBY),
    (1010, 0, 4, -58, bytes.fromhex("24587c1e0735"), b"\x0b\x09EF-R350913"),
    (1020, 1, 3, -88, bytes.fromhex("3db59febd16a"), bytes.fromhex("1eff060001092022e96944d81d8f5f4cc5c9b118") + bytes(11)),
    (1030, 1, 2, -90, bytes.fromhex("c845b5d46593"), b""),
    (1040, 1, 1, -90, bytes.fromhex("4845b5d46593"), b""),
]


def raw_line(packet):
    ticks, addr_type, adv_type, rssi, addr, adv = packet
    return b"~" + base64.b64encode(u.RECORD.pack(ticks, addr_type, adv_type, rssi, len(adv), addr) + adv)


class PcapTest(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "t.pcap")
        with open(self.path, "wb") as f:
            f.write(u.PCAP_HEADER)
            for p in PACKETS:
                f.write(u.pcap_record(1_800_000_000 + p[0] / 1000, u.parse_raw(raw_line(p))))

    def test_round_trip(self):
        back = list(u.read_pcap(self.path))
        for sent, got in zip(PACKETS[:4], back):
            self.assertEqual(sent[1:], got[1:])
            self.assertAlmostEqual(got[0], 1_800_000_000 + sent[0] / 1000, places=5)
        self.assertEqual(len(back), len(PACKETS))

    def test_damaged_line_is_skipped(self):
        line = raw_line(PACKETS[0])
        self.assertIsNone(u.parse_raw(line[:-8]))
        self.assertIsNone(u.parse_raw(b"~###"))
        self.assertIsNone(u.parse_raw(b"~"))

    @unittest.skipUnless(shutil.which("tshark"), "tshark neni nainstalovany")
    def test_wireshark_reads_it(self):
        out = subprocess.run(["tshark", "-r", self.path, "-T", "json"], capture_output=True, text=True, check=True).stdout
        frames = [f["_source"]["layers"] for f in json.loads(out)]
        self.assertEqual(len(frames), len(PACKETS))
        self.assertNotIn("Malformed", out)
        self.assertNotIn("Incorrect CRC", out)
        self.assertNotIn("btle.crc.incorrect", out)
        self.assertEqual(frames[0]["btle"]["btle.advertising_address"], "54:09:de:65:13:e5")
        self.assertIn("EF-R350913", json.dumps(frames[1]))
        self.assertEqual(frames[0]["btle_rf"]["btle_rf.signal_dbm"], "-74")


class ClockTest(unittest.TestCase):
    def test_late_packets_and_wrap(self):
        clock = u.Clock()
        start = u.TICKS_PERIOD - 1000
        for i in range(100):
            delay = 0.5 if i % 10 else 0.0
            got = clock.host_time((start + i * 100) % u.TICKS_PERIOD, 5000 + i * 0.1 + delay)
            if i >= 10:
                self.assertAlmostEqual(got, 5000 + i * 0.1, delta=0.01)

    def test_restart_of_the_pico(self):
        clock = u.Clock()
        clock.host_time(900000, 5000.0)
        self.assertAlmostEqual(clock.host_time(2000, 5010.0), 5010.0, delta=0.01)


if __name__ == "__main__":
    unittest.main()
