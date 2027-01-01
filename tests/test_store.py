"""Time, files and the limit of the flash."""

import os
import unittest

import shim


class Time(unittest.TestCase):
    def setUp(self):
        shim.flash()
        self.store = shim.power_on()

    def run_for(self, seconds, step=1000):
        for _ in range(seconds * 1000 // step):
            shim.advance(step)
            self.store.tick()

    def test_records_before_the_clock_was_set_get_the_right_time(self):
        self.run_for(100)
        self.assertEqual(self.store.utc(1, 40), 0)
        self.store.set_time(1790000100, "client")
        self.assertEqual(self.store.utc(1, 40), 1790000040)
        store = shim.power_on()
        self.assertEqual((store.boot, store.utc(1, 40), store.utc(2, 0)), (2, 1790000040, 0))

    def test_clock_set_during_a_slow_start(self):
        shim.advance(7000)  # Wi-Fi is connecting and tick() does not run yet
        self.store.set_time(1790000007, "ntp")
        self.store.tick()
        self.assertEqual(self.store.utc(1, self.store.up), 1790000007)

    def test_wrong_clock_is_refused(self):
        self.assertFalse(self.store.set_time(1000, "client"))
        self.assertEqual(self.store.boots, {})

    def test_repeated_sync_does_not_write_again(self):
        self.store.set_time(1790000000, "client")
        before = os.stat(self.store.BOOTS).st_size
        self.run_for(50)
        self.store.set_time(1790000050, "client")
        self.assertEqual(os.stat(self.store.BOOTS).st_size, before)

    def test_uptime_survives_the_overflow_of_the_counter(self):
        self.run_for(13 * 86400, 60000)
        self.assertEqual(self.store.up, 13 * 86400)


class Files(unittest.TestCase):
    def setUp(self):
        shim.flash()
        self.store = shim.power_on()

    def assert_fifth_free(self):
        free, total = self.store.space()
        self.assertGreaterEqual(free * 5, total)

    def test_history_drops_only_the_oldest_file_and_keeps_the_limit(self):
        self.store.replace(self.store.CAPTURE, ["x" * 20000])
        row = "61,123456,17,1234,-88,-71,-60,1\n"
        for _ in range(2000):
            self.store.add_history([row] * 10)
            self.assert_fifth_free()
        free, total = self.store.space()
        self.assertLess(free, total * 0.25)  # the rest of the flash is really used
        names = [name for name, _ in self.store.csv_files() if name.startswith("csv_hist_")]
        self.assertGreater(len(names), 10)
        self.assertNotIn("csv_hist_0001.py", names)
        numbers = [int(name[9:13]) for name in names]
        self.assertEqual(numbers, list(range(numbers[0], numbers[0] + len(names))))
        for name in names:
            self.assertLessEqual(self.store.size(name), 16384 + 100)
            self.assertEqual(next(self.store.lines(name)) + "\n", self.store.HIST_HEADER)

    def test_growing_table_pushes_out_history(self):
        for _ in range(2000):
            self.store.add_history(["61,123456,17,1234,-88,-71,-60,1\n"] * 10)
        self.store.replace(self.store.CAPTURE, ["y" * 40000])
        self.assert_fifth_free()

    def test_other_files_count_too(self):
        for _ in range(1000):
            self.store.add_history(["61,123456,17,1234,-88,-71,-60,1\n"] * 10)
        with open("other.bin", "wb") as f:
            f.write(bytes(200000))
        self.store.add_history(["61,123456,17,1234,-88,-71,-60,1\n"])
        self.assert_fifth_free()

    def test_new_version_of_a_file_fits_on_a_full_flash(self):
        for _ in range(600):
            self.store.add_history(["61,123456,17,1234,-88,-71,-60,1\n"] * 10)
        self.store.replace(self.store.CAPTURE, ["x" * 20000])
        with open("other.bin", "wb") as f:
            f.write(bytes(self.store.space()[0]))
        self.assertEqual(self.store.space()[0], 0)
        free = []

        def rows():
            free.append(self.store.space()[0])
            yield "y" * 24000

        self.store.replace(self.store.CAPTURE, rows())
        self.assertGreaterEqual(free[0], 24000)
        self.assertEqual(self.store.size(self.store.CAPTURE), 24000)

    def test_saving_with_enough_space_deletes_nothing_more(self):
        self.store.replace(self.store.CAPTURE, ["x" * 20000])
        for _ in range(2000):
            self.store.add_history(["61,123456,17,1234,-88,-71,-60,1\n"] * 10)
        before = self.store.csv_files()
        self.store.replace(self.store.CAPTURE, ["y" * 20000])
        self.assertEqual(self.store.csv_files(), before)

    def test_newest_history_stays_on_a_full_flash(self):
        with open("other.bin", "wb") as f:
            f.write(bytes(600000))
        for i in range(1200):
            self.store.add_history(["61,%d,17,1234,-88,-71,-60,1\n" % i] * 2)
        names = [name for name, _ in self.store.csv_files()]
        self.assertEqual(len(names), 1)
        rows = list(self.store.table(names[0]))
        self.assertEqual(rows[-1]["uptime_s"], "1199")

    def test_append_starts_again_when_columns_change(self):
        self.store.replace("csv_groups.py", ["group,mac,profile\n", "G1,aa,Apple\n"])
        self.store.append("csv_groups.py", "boot,event\n", ["1,join\n"])
        self.assertEqual(list(self.store.lines("csv_groups.py")), ["boot,event", "1,join"])

    def test_append_drops_the_older_half_over_the_limit(self):
        for i in range(400):
            self.store.append("csv_log.py", "n,text\n", ["%d,abcdefgh\n" % i], 2000)
            self.assertLess(self.store.size("csv_log.py"), 2100)
        rows = list(self.store.table("csv_log.py"))
        self.assertEqual(rows[-1]["n"], "399")
        self.assertEqual([int(r["n"]) for r in rows], list(range(int(rows[0]["n"]), 400)))

    def test_broken_text_is_read(self):
        with open("csv_labels.py", "wb") as f:
            f.write("BLE:aa,kuchyň\nBLE:bb,\xc4".encode("latin-1", "replace") + b"\xc4\n")
        self.assertEqual(len(list(self.store.lines("csv_labels.py"))), 2)

    def test_three_quick_crashes_in_a_row(self):
        self.assertEqual(self.store.note_crash(5, 20, "a"), 1)
        self.assertEqual(self.store.note_crash(6, 3000, "b"), 0)
        self.assertEqual(self.store.note_crash(7, 20, "c"), 1)
        self.assertEqual(self.store.note_crash(8, 20, "d,e\nf"), 2)
        self.assertEqual(self.store.note_crash(9, 20, "g"), 3)

    def test_settings(self):
        self.assertEqual(self.store.config["scan"], "active")
        self.store.config["scan"] = "passive"
        self.store.save_config()
        self.assertEqual(shim.power_on().config["scan"], "passive")
        with open("config.json", "w") as f:
            f.write("{broken")
        store = shim.power_on()
        self.assertEqual(store.config["ap_pass"], "wukong2040")
        self.assertIn("config.json", store.last_error)


if __name__ == "__main__":
    unittest.main()
