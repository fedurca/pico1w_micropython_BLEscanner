"""Decoders against packets captured by the logger and against published examples."""

import csv
import unittest

import shim

import ble_decode


def decode(text):
    keys = ("name", "vendor", "kind", "stable", "detail", "fp", "links")
    return dict(zip(keys, ble_decode.decode(bytes.fromhex(text.replace(" ", "")))))


class Captured(unittest.TestCase):
    def test_nearby_with_and_without_tx_power(self):
        a = decode("02011a 020a0c 0aff4c00 10050b1c839096")
        self.assertEqual((a["vendor"], a["kind"], a["detail"]), ("Apple", "Nearby", "používaný"))
        self.assertTrue(a["links"][0])

    def test_handoff_does_not_change_kind_or_fingerprint(self):
        near = decode("02011a 0aff4c00 10050b1c839096")
        both = decode("02011a 1aff4c00 0c0e0049a748f28a1927bd62fd895b5a 10050b1c839096")
        self.assertEqual(both["kind"], "Nearby")
        self.assertEqual(both["links"][0], near["links"][0])
        self.assertTrue(both["links"][1])

    def test_findmy(self):
        self.assertEqual(decode("07ff4c0012020002")["detail"], "u majitele, baterie plná")
        lost = decode("1eff4c00121910" + "57364dc7fb77866c40c91076603cb37c1f59f923ab3a" + "0300")
        self.assertEqual((lost["kind"], lost["detail"]), ("AirTag", "bez majitele, baterie plná"))

    def test_airpods_next_to_tracker_block(self):
        d = decode("16ff4c00071106349a676a799ba24d0efe1cd4d41ddce10716b2fc01012e03")
        self.assertEqual((d["vendor"], d["kind"]), ("Apple", "AirPods"))
        self.assertEqual(d["detail"], "u majitele, baterie plná")

    def test_airpods_model_and_battery(self):
        d = decode("1eff4c00 0719 01 0e20 55 99 b7 39 00 00" + "9672711ae6a965737c80d805039773d1")
        self.assertEqual((d["kind"], d["detail"]), ("AirPods", "AirPods Pro, baterie 90/90/70 %"))

    def test_tracker_block(self):
        self.assertEqual(decode("0716b2fc01011401")["kind"], "AirTag")
        lost = decode("1e16b2fc01002a41fd158a3cd03cb4773b835c465cbbd8f49242df3e870254")
        self.assertEqual((lost["vendor"], lost["kind"], lost["detail"]), ("Apple", "FindMy tag", "bez majitele, baterie plná"))

    def test_airplay_address(self):
        d = decode("02011a17ff4c0009081302c0a81f451b581608003b3c625684cfeb")
        self.assertEqual((d["kind"], d["stable"], d["detail"]), ("AirPlay", "IP:192.168.31.69", "192.168.31.69"))

    def test_google(self):
        self.assertEqual(decode("1e16f3fe4a172349445635113219d3705be832123d7f350f2e490c0b6f2c97")["kind"], "Google Nearby")
        self.assertEqual(decode("0201021616f1fc048273f0d6028c3fea922f283335bebead3bba")["kind"], "Google Presence")
        self.assertEqual(decode("03039ffe17169ffe0000000000000000000000000000000000000000")["kind"], "Google FE9F")
        self.assertEqual(decode("09ffe00034fcca9659f5")["vendor"], "Google")

    def test_fast_pair_battery(self):
        d = decode("020afc10162cfe00403800241821bb5b33646446")
        self.assertEqual((d["kind"], d["detail"]), ("Fast Pair", "baterie 100/100/70 %"))

    def test_ecoflow_serial(self):
        for rest in ("548c01596f3e11", "54000105003ef8"):
            d = decode("0201061bffb5b513523335315a4542354847374130393133" + rest)
            self.assertEqual((d["vendor"], d["kind"], d["stable"]), ("EcoFlow", "EcoFlow", "SN:R351ZEB5HG7A0913"))

    def test_windows(self):
        d = decode("1eff0600 01092002 e9146836 240ca06fa66589c7028ee7d72dfe8b99f0a68f")
        self.assertEqual((d["vendor"], d["kind"], d["name"]), ("Microsoft", "Windows PC", ""))
        d = decode("1cff0600 0109210a 5cb21871 eb50 4445534b544f502d314132423343 34")
        self.assertEqual((d["name"], d["detail"]), ("DESKTOP-1A2B3C4", "sdílení se všemi v okolí"))

    def test_others(self):
        self.assertEqual(decode("020102030369fd171669fd1016abece55af45fb5dc74e92552001e7ee83095")["kind"], "Galaxy offline")
        self.assertEqual(decode("030282fd17ff2d0104000202b0320c05cc49362a6000020033000000")["vendor"], "Sony")
        self.assertEqual(decode("020106051661fe000205ffda010002")["vendor"], "Logitech")
        self.assertEqual(decode("02010609ff8a0454e238b0000005050162f5da")["vendor"], "Taelek")

    def test_rotating_content_does_not_change_the_fingerprint(self):
        a = decode("1eff0600 01092002 e9146836 240ca06fa66589c7028ee7d72dfe8b99f0a68f")
        b = decode("1eff0600 01092002 11223344 000102030405060708090a0b0c0d0e0f101112")
        self.assertEqual(a["fp"], b["fp"])

    def test_every_stored_packet_decodes(self):
        count = 0
        for name in ("boot39", "boot53"):
            with open("%s/tests/data/%s/csv_capture.py" % (shim.ROOT, name)) as f:
                for row in csv.DictReader(f):
                    for key in ("adv_hex", "rsp_hex"):
                        if row[key]:
                            d = decode(row[key])
                            self.assertTrue(d["kind"] or d["name"], row[key])
                            count += 1
        self.assertGreater(count, 60)


class Published(unittest.TestCase):
    """None of these devices was in range, so only the examples from the specifications are checked."""

    def test_ruuvi(self):
        d = decode("1bff9904 0512FC5394C37C0004FFFC040CAC364200CDCBB8334C884F")
        self.assertEqual((d["kind"], d["stable"], d["detail"]), ("Ruuvi", "RU:cbb8334c884f", "24.3 °C 53 % vlhkost 1000 hPa"))

    def test_bthome(self):
        d = decode("020106 0b094449592d73656e736f72 0a16d2fc4002c40903bf13")
        self.assertEqual((d["name"], d["kind"], d["detail"]), ("DIY-sensor", "BTHome", "25.0 °C 50.5 % vlhkost"))

    def test_xiaomi(self):
        d = decode("020106 151695fe 5020aa01fe9bb8dda8654c0d1004b2007502")
        self.assertEqual((d["stable"], d["detail"]), ("MI:4c65a8ddb89b", "model 01aa 17.8 °C 63 % vlhkost"))

    def test_smarttag(self):
        d = decode("17165afd 136bfa00c84062b28f00e260c3000000ad018b47")
        self.assertEqual((d["vendor"], d["kind"], d["detail"]), ("Samsung", "SmartTag", "den bez majitele, baterie plná"))

    def test_find_hub(self):
        self.assertEqual(decode("020106 1916aafe41" + "11" * 20 + "80")["detail"], "bez majitele")
        self.assertEqual(decode("020106 1916aafe40" + "11" * 20 + "80")["kind"], "Find Hub")

    def test_eddystone_uid(self):
        d = decode("0303aafe 1516aafe00ee" + "0102030405060708090a" + "0b0c0d0e0f10")
        self.assertEqual(d["stable"], "ED:0102030405060708090a0b0c0d0e0f10")

    def test_ibeacon(self):
        d = decode("02011a 1aff4c000215" + "e2c56db5dffb48d2b060d0f5a71096e0" + "0001 0203 c5")
        self.assertEqual((d["kind"], d["stable"]), ("iBeacon", "IB:e2c56db5dffb48d2b060d0f5a71096e0:1:515"))

    def test_drone_serial(self):
        d = decode("1e16faff" + "0d01" + "0012" + b"1581F4XFC23450ABCDEF".hex() + "000000")
        self.assertEqual((d["kind"], d["stable"]), ("Drone ID", "UAS:1581F4XFC23450ABCDEF"))


class Broken(unittest.TestCase):
    def test_truncated_and_random_bytes_never_raise(self):
        import random

        random.seed(1)
        for size in range(32):
            for _ in range(400):
                raw = bytes(random.choice((random.randrange(256), 0x4C, 0x16, 0xFF, 0x12, 0x07, 0x10, size)) for _ in range(size))
                ble_decode.decode(raw)
        good = bytes.fromhex("02011a1aff4c000c0e0049a748f28a1927bd62fd895b5a10050b1c839096")
        for cut in range(len(good)):
            ble_decode.decode(good[:cut])
        for code in ble_decode.EXTRA:
            for size in range(28):
                for ad in (0x16, 0xFF):
                    raw = bytes([size + 3, ad, code & 255, code >> 8]) + bytes(random.randrange(256) for _ in range(size))
                    ble_decode.decode(raw)

    def test_broken_name(self):
        self.assertEqual(decode("0509" + "41ff4200")["name"], "AB\0")



class SeveralBlocks(unittest.TestCase):
    """A later block of the payload never erases what an earlier one has said."""

    def decode(self, text):
        import ble_decode

        return ble_decode.decode(bytes.fromhex(text.replace(" ", "")))

    def test_windows_without_a_name_keeps_the_local_name(self):
        name, _, kind, *_ = self.decode("0409 616263 0aff0600 0109 2002 112233")
        self.assertEqual((name, kind), ("abc", "Windows PC"))

    def test_fast_pair_battery_stays(self):
        battery = "0a16 2cfe 00 1011 33 646446"
        alone = self.decode(battery)[4]
        self.assertEqual(alone, "baterie 100/100/70 %")
        for other in ("0416 2cfe 00", "05ff 7500 0102", "0516 aafe 1000"):
            self.assertEqual(self.decode(battery + other)[4], alone, other)
            self.assertEqual(self.decode(other + battery)[4] != "", True, other)
        self.assertEqual(self.decode("05ff 7500 0102" + battery)[4], alone)

    def test_known_service_wins_over_unknown_and_later_ones(self):
        pair, unknown, nearby = "0616 2cfe 001122", "0416 3412 01", "0416 f3fe 01"
        for text in (pair + unknown, unknown + pair, pair + nearby, "0303 3412" + pair, "0303 2cfe" + unknown):
            self.assertEqual(self.decode(text)[1:3], ("Google", "Fast Pair"), text)
        self.assertEqual(self.decode("0303 0f18" + unknown)[2], "UUID 1234")
        self.assertEqual(self.decode("0303 0f18")[2], "UUID 180f")

    def test_unknown_data_are_shown_when_there_is_nothing_better(self):
        self.assertEqual(self.decode("05ff 7500 0102")[4], "0102")


if __name__ == "__main__":
    unittest.main()
