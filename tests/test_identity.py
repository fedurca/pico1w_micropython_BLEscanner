"""Grouping of changing addresses, labels, history and the saved table."""

import random
import unittest

import shim

NEARBY = "02011a 0aff4c00 1005%02x1c%s"
WINDOWS = "1eff0600 01092002 %s 240ca06fa66589c7028ee7d72dfe8b99f0a68f"


def packet(text):
    return bytes.fromhex(text.replace(" ", ""))


def nearby(tag, action=7):
    return packet(NEARBY % (action, tag))


def windows(salt):
    return packet(WINDOWS % salt)


class Base(unittest.TestCase):
    def setUp(self):
        shim.flash()
        self.start()

    def start(self):
        self.store = shim.power_on()
        import identity
        import people

        self.people = people
        self.identity = identity
        people.load()
        identity.load()

    def hear(self, seconds, *devices):
        """Every device sends one packet a second: (address, payload, RSSI)."""
        for _ in range(seconds):
            for addr, payload, rssi in devices:
                self.identity.touch(1, addr, 0, rssi, payload, shim.time.ticks_ms())
            shim.advance(1000)
            self.store.tick()
            self.identity.tick()

    def rows(self, grouped=True):
        return [dict(zip(self.identity.COLS, row)) for row in self.identity.rows(grouped)]

    def ids(self):
        return sorted(row["id"] for row in self.rows())


A = bytes.fromhex("4a0000000001")
B = bytes.fromhex("5b0000000002")
C = bytes.fromhex("6c0000000003")
D = bytes.fromhex("7d0000000004")


class Rotation(Base):
    def test_joined_after_a_minute_of_silence(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(30, (B, windows("22222222"), -62))
        self.assertEqual(len(self.ids()), 2)
        self.hear(40, (B, windows("22222222"), -62))
        rows = self.rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["conf"], rows[0]["count"], rows[0]["packets"]), (70, 2, 190))
        self.assertTrue(rows[0]["macs"].startswith("5b:00"))

    def test_two_candidates_stay_apart(self):
        self.hear(120, (A, windows("11111111"), -60), (B, windows("22222222"), -62))
        self.hear(100, (C, windows("33333333"), -61))
        self.assertEqual(len(self.ids()), 3)

    def test_two_new_addresses_stay_apart(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -60), (C, windows("33333333"), -61))
        self.assertEqual(len(self.ids()), 3)

    def test_old_address_still_active(self):
        self.hear(60, (A, windows("11111111"), -60))
        self.hear(100, (A, windows("11111111"), -60), (B, windows("22222222"), -60))
        self.assertEqual(len(self.ids()), 2)

    def test_different_shape_or_strength(self):
        self.hear(120, (A, windows("11111111"), -60), (B, nearby("aaaaaa"), -60))
        self.hear(100, (C, windows("33333333"), -85))
        self.assertEqual(len(self.ids()), 3)

    def test_split_when_the_old_address_returns(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -62))
        self.assertEqual(len(self.ids()), 1)
        self.hear(5, (A, windows("11111111"), -60), (B, windows("22222222"), -62))
        self.assertEqual(len(self.ids()), 2)
        self.assertIn("split", "".join(self.identity.events))
        self.hear(100, (A, windows("11111111"), -60), (B, windows("22222222"), -62))
        self.assertEqual(len(self.ids()), 2)

    def test_split_keeps_the_order_of_the_newer_addresses(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -60))
        self.hear(100, (C, windows("33333333"), -60))
        self.hear(100, (D, windows("44444444"), -60))
        self.assertEqual(len(self.ids()), 1)
        devices = self.identity.devices
        for addr in (B, C):  # the order in the table must not matter
            devices[addr] = devices.pop(addr)
        self.hear(1, (A, windows("11111111"), -60))
        gen = self.identity._GEN
        self.assertEqual([devices[a][gen] for a in (B, C, D)], [0, 1, 2])
        row = [r for r in self.rows() if r["count"] == 3][0]
        self.assertEqual(row["first"], (1, 120))
        group = self.identity.groups[devices[B][self.identity._GID]]
        self.assertEqual((group[self.identity._TOP], group[self.identity._GFUP]), (2, 120))
        self.hear(1, (C, windows("33333333"), -60))
        self.assertEqual({r["macs"][:2]: r["count"] for r in self.rows()}, {"4a": 1, "6c": 2, "7d": 1})

    def test_split_keeps_addresses_that_transmit_together(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -60))
        self.hear(2, (B, nearby("abcdef"), -60), (C, nearby("abcdef"), -60))
        self.assertEqual(len(self.ids()), 1)
        self.hear(1, (A, windows("11111111"), -60))
        self.hear(20, (B, nearby("abcdef"), -60), (C, nearby("abcdef"), -60))
        self.assertEqual(sorted(r["count"] for r in self.rows()), [1, 2])

    def test_permanent_address_never_joins(self):
        static = bytes.fromhex("c40000000001")
        self.hear(120, (static, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -60))
        self.assertEqual(len(self.ids()), 2)

    def test_long_chain(self):
        for i in range(8):
            self.hear(300, (bytes([0x40 + i, 0, 0, 0, 0, i]), windows("%08x" % (i * 7919)), -60))
        rows = self.rows()
        self.assertEqual((len(rows), rows[0]["count"], rows[0]["packets"]), (1, 8, 2400))


class SameContent(Base):
    def test_nearby_tag_joins_at_once(self):
        self.hear(10, (A, nearby("abcdef"), -60))
        self.hear(1, (B, nearby("abcdef"), -70))
        rows = self.rows()
        self.assertEqual((len(rows), rows[0]["conf"]), (1, 95))
        self.hear(20, (A, nearby("abcdef"), -60), (B, nearby("abcdef"), -70))
        self.assertEqual(len(self.ids()), 1)

    def test_different_tags_stay_apart(self):
        self.hear(100, (A, nearby("abcdef"), -60), (B, nearby("abcdee"), -60))
        self.assertEqual(len(self.ids()), 2)

    def test_airplay_address(self):
        one = packet("02011a 11ff4c00 09081302c0a81f451b58 160200 01")
        two = packet("02011a 11ff4c00 09081305c0a81f451b58 160200 02")
        self.hear(5, (A, one, -60))
        self.hear(5, (B, two, -80))
        rows = self.rows()
        self.assertEqual((len(rows), rows[0]["stable"]), (1, "IP:192.168.31.69"))


class Names(Base):
    def test_label_and_person_follow_the_device(self):
        self.hear(120, (A, windows("11111111"), -60))
        found = self.identity.find("BLE:4a:00:00:00:00:01")
        ident = self.identity.durable(found)
        self.assertTrue(ident.startswith("G"))
        pid = self.people.add_person("Jan")
        self.people.assign(self.identity.idents(found[0]), ident, pid)
        self.people.set_label(ident, "notebook")
        self.identity.bind_all()
        self.hear(100, (B, windows("22222222"), -60))
        row = self.rows()[0]
        self.assertEqual((row["id"], row["person"], row["label"], row["count"]), (ident, "Jan", "notebook", 2))
        self.identity.save()
        self.start()
        self.hear(3, (B, windows("22222222"), -60))
        row = self.rows()[0]
        self.assertEqual((row["id"], row["person"], row["label"], row["count"]), (ident, "Jan", "notebook", 2))

    def test_group_keeps_its_number_when_the_older_address_is_found(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(20, (B, windows("22222222"), -60))
        ident = self.identity.durable([self.identity.devices[B]])
        self.people.set_label(ident, "notebook")
        self.identity.bind_all()
        self.hear(70, (B, windows("22222222"), -60))
        rows = self.rows()
        self.assertEqual([(row["id"], row["label"], row["count"]) for row in rows], [(ident, "notebook", 2)])
        event = self.identity.events[-1].split(",")
        self.assertEqual(event[2:6], ["join", ident, "5b:00:00:00:00:02", "4a:00:00:00:00:01"])
        self.hear(3, (A, windows("11111111"), -60), (B, windows("22222222"), -60))
        self.assertEqual({row["macs"][:2]: row["count"] for row in self.rows()}, {"4a": 1, "5b": 1})

    def test_two_groups_become_one(self):
        self.hear(120, (A, nearby("aaaaaa"), -60))
        self.hear(90, (B, nearby("bbbbbb"), -60))
        self.hear(5, (B, nearby("bbbbbb"), -60), (C, windows("33333333"), -60))
        self.hear(70, (C, windows("33333333"), -60), (B, nearby("bbbbbb"), -60))
        self.hear(90, (D, windows("44444444"), -60), (B, nearby("bbbbbb"), -60))
        self.assertEqual([row["count"] for row in self.rows()], [2, 2])
        self.hear(2, (D, nearby("cccccc"), -60), (B, nearby("cccccc"), -60))
        rows = self.rows()
        self.assertEqual([(row["id"], row["count"], row["conf"]) for row in rows], [("G1", 4, 70)])
        self.assertEqual(self.identity.events[-1].split(",")[3:6:2], ["G1", "G2"])
        self.assertEqual(list(self.identity.groups), [1])
        self.hear(100, (D, nearby("cccccc"), -60), (B, nearby("cccccc"), -60))
        self.assertEqual(len(self.rows()), 1)

    def test_joined_groups_share_the_name_even_after_a_restart(self):
        self.hear(20, (A, nearby("aaaaaa"), -60), (B, nearby("bbbbbb"), -61))
        for addr, name in ((A, "Jan"), (B, "")):
            ident = self.identity.durable([self.identity.devices[addr]])
            if name:
                self.people.assign([], ident, self.people.add_person(name))
        self.identity.bind_all()
        self.hear(2, (A, nearby("cccccc"), -60), (B, nearby("cccccc"), -60))
        self.assertEqual([(row["person"], row["count"]) for row in self.rows()], [("Jan", 2)])
        self.identity.save()
        self.start()
        self.assertEqual([(row["person"], row["count"]) for row in self.rows()], [("Jan", 2)])

    def test_split_keeps_the_person_with_the_older_address(self):
        self.hear(120, (A, windows("11111111"), -60))
        ident = self.identity.durable(self.identity.find("BLE:4a:00:00:00:00:01"))
        self.people.assign([], ident, self.people.add_person("Jan"))
        self.identity.bind_all()
        self.hear(100, (B, windows("22222222"), -60))
        self.hear(3, (A, windows("11111111"), -60), (B, windows("22222222"), -60))
        people = {row["macs"][:2]: row["person"] for row in self.rows()}
        self.assertEqual(people, {"4a": "Jan", "5b": ""})

    def test_new_groups_never_take_an_old_number(self):
        self.store.replace("csv_persons.py", ["person,name,member\n", "P3,LF,G296\n"])
        self.store.replace("csv_groups.py", ["group,mac,profile\n", "G560,aa:bb,Apple\n"])
        self.start()
        self.hear(3, (A, windows("11111111"), -60))
        self.assertEqual(self.identity.durable(self.identity.find("BLE:4a:00:00:00:00:01")), "G561")
        self.assertEqual(self.rows()[0]["person"], "")

    def test_irk_recognises_the_owner(self):
        # Test vector from the Bluetooth specification, volume 3, part H, appendix D.7.
        self.store.config["irk"]["telefon LF"] = "ec0234a357c8ad05341010a60a397d9b"
        self.people.load_keys()
        self.assertEqual(self.people.resolve(bytes.fromhex("7081940dfbaa")), "IRK:telefon LF")
        self.assertEqual(self.people.resolve(bytes.fromhex("7081940dfbab")), "")
        self.hear(3, (bytes.fromhex("7081940dfbaa"), nearby("123456"), -60))
        self.assertEqual(self.rows()[0]["stable"], "IRK:telefon LF")

    def test_reversed_irk_in_base64(self):
        import base64

        key = bytes.fromhex("ec0234a357c8ad05341010a60a397d9b")[::-1]
        self.store.config["irk"]["x"] = base64.b64encode(key).decode()
        self.people.load_keys()
        self.assertEqual(self.people.resolve(bytes.fromhex("7081940dfbaa")), "IRK:x")

    def test_arrival_and_departure(self):
        self.hear(3, (A, windows("11111111"), -60))
        ident = self.identity.durable(self.identity.find("BLE:4a:00:00:00:00:01"))
        self.people.set_alert(ident, True)
        self.identity.bind_all()
        self.hear(2, (A, windows("11111111"), -60))
        self.assertEqual(self.identity.arrivals, [ident])
        self.hear(299)
        self.assertEqual(self.people.left(), [ident])
        self.assertEqual(self.people.left(), [])
        self.hear(2, (A, windows("11111111"), -60))
        self.assertEqual(self.identity.arrivals, [ident, ident])


class Table(Base):
    def test_full_table_drops_the_longest_silent_anonymous(self):
        static = bytes.fromhex("c40000000001")
        self.hear(2, (static, packet("0201060409616263"), -60))
        for i in range(200):
            self.hear(1, (bytes([0x40 + i % 64, 1, 2, 3, 4, i]), windows("%08x" % (i * 7919)), -60 - i % 30))
        self.assertEqual(len(self.identity.devices), self.identity.CAPACITY)
        self.assertIn(static, self.identity.devices)
        self.assertIn(bytes([0x40 + 199 % 64, 1, 2, 3, 4, 199]), self.identity.devices)

    def test_many_permanent_addresses_do_not_block_the_table(self):
        for i in range(100):
            self.hear(1, (bytes([0xC0 + i % 64, 1, 2, 3, 4, i]), packet("0201060409616263"), -60))
        self.hear(3600)
        for i in range(60):
            self.hear(1, (bytes([0x40 + i, 1, 2, 3, 4, i]), windows("%08x" % (i * 7919)), -60 - i % 30))
        self.assertTrue(all(bytes([0x40 + i, 1, 2, 3, 4, i]) in self.identity.devices for i in range(60)))

    def test_state_survives_a_restart(self):
        self.store.set_time(1790000000, "client")
        self.hear(50, (A, nearby("abcdef"), -60), (bytes.fromhex("c40000000001"), packet("0201060409616263"), -70))
        self.identity.touch(1, A, 4, -61, packet("0509") + b"Jan\xc4", shim.time.ticks_ms())
        self.identity.save()
        before = {row["id"]: row for row in self.rows()}
        self.start()
        after = {row["id"]: row for row in self.rows()}
        self.assertEqual(set(before), set(after))
        for key, row in after.items():
            for name in ("name", "vendor", "kind", "packets", "bytes", "best", "first", "last", "macs", "type", "hist"):
                self.assertEqual(row[name], before[key][name], (key, name))
        self.assertEqual(self.store.utc(*after["BLE:4a:00:00:00:00:01"]["first"]), 1790000000)

    def test_stable_id_survives_a_restart_without_being_in_the_last_packet(self):
        airplay = packet("02011a 11ff4c00 09081302c0a81f451b58 160200 01")
        self.hear(5, (A, airplay, -60))
        self.hear(5, (A, nearby("abcdef"), -60))
        self.store.config["irk"]["x"] = "ec0234a357c8ad05341010a60a397d9b"
        self.people.load_keys()
        self.hear(1, (bytes.fromhex("7081940dfbaa"), nearby("123456"), -60))
        self.assertEqual(sorted(r["stable"] for r in self.rows()), ["IP:192.168.31.69", "IRK:x"])
        self.identity.save()
        self.start()  # the key was not saved, so its ID must not come back
        self.assertEqual(sorted(r["stable"] for r in self.rows()), ["", "IP:192.168.31.69"])
        self.hear(1, (A, nearby("abcdef"), -60))
        self.hear(1, (B, airplay, -60))
        self.assertIn(2, [r["count"] for r in self.rows()])

    def test_group_keeps_its_first_time_after_a_restart(self):
        self.hear(120, (A, windows("11111111"), -60))
        self.hear(100, (B, windows("22222222"), -60))
        devices = self.identity.devices
        devices[A] = devices.pop(A)  # the newer address is saved first
        self.identity.save()
        self.start()
        self.assertEqual([(r["count"], r["first"]) for r in self.rows()], [(2, (1, 0))])

    def test_active_devices_keep_their_counts_after_a_restart(self):
        static = [(bytes([0xC0 + i, 9, 9, 9, 9, 9]), packet("0201060409616263"), -60) for i in range(20)]
        self.hear(3, *static)
        active = [(bytes([0x40 + i, 7, 7, 7, 7, i]), windows("%08x" % (i * 7919)), -60 - i) for i in range(34)]
        gone = [(bytes([0x40 + i, 8, 8, 8, 8, i]), windows("%08x" % (i * 104729)), -90 + i % 5) for i in range(30)]
        self.hear(3, *gone)
        self.hear(30, *active)
        self.identity.save()
        self.start()
        fresh = [(bytes([0x40 + i, 6, 6, 6, 6, i]), windows("%08x" % (i * 15485863 & 0xFFFFFFFF)), -80) for i in range(8)]
        self.hear(2, *(fresh + active + static))
        for addr, _, _ in active:
            self.assertEqual(self.identity.devices[addr][self.identity._PACKETS], 32)

    def test_file_of_the_older_firmware_is_read_without_its_groups(self):
        with open(shim.ROOT + "/tests/data/boot53/csv_capture.py", "rb") as f:
            data = f.read()
        with open("csv_capture.py", "wb") as f:
            f.write(data)
        self.start()
        rows = self.rows()
        self.assertEqual(len(rows), data.count(b"\n") - 1)
        self.assertEqual(self.store.last_error, "")
        self.assertFalse(any(row["id"].startswith("G") for row in rows))
        eco = [row for row in rows if row["stable"] == "SN:R351ZEB5HG7A0913"]
        self.assertEqual(len(eco), 1)
        self.assertGreater(eco[0]["packets"], 100)

    def test_packets_with_any_content(self):
        random.seed(2)
        for i in range(3000):
            raw = bytes(random.choice((random.randrange(256), 0x4C, 0x16, 0xFF, 0x12, 0x10)) for _ in range(random.randrange(32)))
            addr = bytes([random.randrange(256), 0, 0, 0, 0, random.randrange(90)])
            self.identity.touch(random.randrange(2), addr, random.randrange(5), -random.randrange(30, 100), raw, shim.time.ticks_ms())
            if i % 7 == 0:
                shim.advance(1000)
                self.store.tick()
                self.identity.tick()
        self.rows()
        self.identity.history()
        self.identity.save()
        self.start()
        self.assertEqual(self.store.last_error, "")


class History(Base):
    def quarter(self, *devices):
        self.hear(900, *devices)
        rows = self.identity.history()
        self.store.add_history(rows)
        return [row.strip().split(",") for row in rows]

    def test_permanent_device_every_quarter_and_others_every_hour(self):
        static = (bytes.fromhex("c40000000001"), packet("0201060409616263"), -70)
        passing = (A, nearby("abcdef"), -60)
        first = self.quarter(static, passing)
        self.assertEqual(first, [["1", "900", "1", "900", "-70", "-70", "-70", "1"]])
        self.quarter(static)
        self.quarter(static)
        last = self.quarter(static)
        self.assertEqual(last[1:], [["1", "3600", "Nearby", "900", "", "", "", "1"]])
        names = {row["dev"]: row for row in self.store.table("csv_devices.py")}
        self.assertEqual((names["1"]["id"], names["1"]["name"]), ("BLE:c4:00:00:00:00:01", "abc"))

    def test_number_is_kept_after_a_restart(self):
        static = (bytes.fromhex("c40000000001"), packet("0201060409616263"), -70)
        self.quarter(static)
        self.identity.save()
        self.start()
        self.assertEqual(self.quarter(static)[0][2], "1")
        self.identity.clear()
        self.assertEqual(self.quarter(static)[0][2], "1")
        self.assertEqual(len(list(self.store.table("csv_devices.py"))), 1)

    def test_anonymous_group_gets_a_number_and_a_row_every_hour(self):
        for i in range(4):
            rows = self.quarter((bytes([0x40 + i, 0, 0, 0, 0, i]), windows("%08x" % (i * 7919)), -60))
            self.assertEqual(len(rows), i == 3)
        self.assertEqual(rows[0][2:4], ["1", "3600"])
        self.assertTrue(next(self.store.table("csv_devices.py"))["id"].startswith("G"))

    def test_named_group_gets_a_row_every_quarter(self):
        self.hear(1, (A, windows("11111111"), -60))
        ident = self.identity.durable([self.identity.devices[A]])
        self.people.set_label(ident, "telefon")
        self.identity.bind_all()
        self.assertEqual(self.quarter((A, windows("11111111"), -60))[0][2:4], ["1", "901"])

    def test_log_of_groups_keeps_the_named_ones(self):
        self.people.labels["G7"] = "x"
        self.identity.events += ["1,5,join,G7,aa,bb,70,0\n"]
        for i in range(900):
            self.identity.events += ["1,%d,join,G%d,aa:bb:cc:dd:ee:ff,,70,0\n" % (i, i + 10)] * 3
            self.identity.save()
        rows = list(self.store.table("csv_groups.py"))
        self.assertEqual((rows[0]["group"], rows[-1]["uptime_s"]), ("G7", "899"))
        self.assertLess(self.store.size("csv_groups.py"), 17000)

    def test_split_devices_have_different_numbers(self):
        self.hear(900, (A, windows("11111111"), -60))
        self.hear(1000, (B, windows("22222222"), -62))
        for _ in range(4):
            rows = self.identity.history()
        self.assertEqual(rows[0].split(",")[2], "1")
        self.hear(100, (A, windows("11111111"), -60), (B, windows("22222222"), -62))
        for r in list(self.identity.devices.values()):
            self.people.labels[self.identity.durable([r])] = "x"
        self.identity.bind_all()
        rows = self.identity.history()
        self.assertEqual(sorted(row.split(",")[2] for row in rows), ["1", "2"])

    def test_registry_does_not_grow_forever(self):
        self.identity.next_dev = 1
        static = (bytes.fromhex("c40000000001"), packet("0201060409616263"), -70)
        self.quarter(static)
        for i in range(700):
            addr = bytes([0x40 + i % 64, 0, 0, 0, i >> 8, i & 255])
            self.hear(1, (addr, windows("%08x" % (i * 7919)), -60))
            self.people.labels[self.identity.durable([self.identity.devices[addr]])] = "x"
            self.identity.bind_all()
            self.identity.history()
            self.people.labels.clear()
            self.identity.bind_all()
        self.assertLess(self.store.size("csv_devices.py"), 16500)
        self.assertIn("BLE:c4:00:00:00:00:01", [row["id"] for row in self.store.table("csv_devices.py")])


if __name__ == "__main__":
    unittest.main()
