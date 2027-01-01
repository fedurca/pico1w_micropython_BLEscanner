"""Radio queue, buttons, buzzer, alerts, regular saving and the safety of the page."""

import base64
import contextlib
import json
import os
import shutil
import subprocess
import unittest

import shim


class Firmware(unittest.TestCase):
    def setUp(self):
        shim.flash()
        self.store = shim.power_on()
        import app
        import guard
        import identity
        import people
        import radio

        self.app, self.guard, self.identity, self.people, self.radio = app, guard, identity, people, radio
        app._beeper = app.Beeper(app.Pin(9))
        app._pixels = shim.NeoPixel(app.Pin(22), 2)
        app._net = shim.WLAN(0)
        app._is_ap = True

    def send(self, addr, payload, rssi=-60, adv_type=0):
        self.radio._irq(5, (1, addr, adv_type, rssi, payload))


class Radio(Firmware):
    A = bytes.fromhex("c40000000001")

    def test_full_queue_counts_lost_packets(self):
        for i in range(100):
            self.send(self.A, bytes([2, 1, 6]))
        self.assertEqual((self.radio.queued(), self.radio.dropped), (63, 37))
        self.radio.drain(16)
        self.assertEqual(self.radio.queued(), 47)
        self.radio.drain(100)
        self.assertEqual((self.radio.packets, self.radio.queued()), (63, 0))
        self.assertEqual(self.identity.devices[self.A][self.identity._PACKETS], 63)

    def test_bad_packet_is_counted_and_does_not_escape(self):
        touch = self.identity.touch
        self.identity.touch = lambda *args: 1 / 0
        self.send(self.A, bytes([2, 1, 6]))
        self.radio.drain()
        self.identity.touch = touch
        self.assertEqual(self.radio.errors, 1)
        self.assertIn("ZeroDivisionError", self.store.last_error)
        self.assertIn("020106", self.store.last_error)

    def test_flags_only_and_empty_packets(self):
        for payload in (b"\x02\x01\x06", b"", b"\x00", b"\x01", bytes(31), b"\xff" * 31):
            self.send(self.A, payload)
        self.radio.drain()
        self.assertEqual((self.radio.errors, self.radio.packets), (0, 6))
        self.assertEqual(self.identity.devices[self.A][self.identity._KIND], "")

    def test_raw_lines_and_their_end(self):
        shim.sys.path.insert(0, shim.ROOT)
        import usb_logger

        out = shim.Stdout()
        with contextlib.redirect_stdout(out):
            self.radio.raw(True)
            self.send(self.A, bytes([2, 1, 6]), -71, 3)
            self.radio.drain()
            line = out.take().strip().encode()
            self.assertEqual(usb_logger.parse_raw(line)[1:], (1, 3, -71, self.A, bytes([2, 1, 6])))
            for _ in range(31):
                shim.advance(1000)
                self.store.tick()
            self.send(self.A, bytes([2, 1, 6]))
            self.radio.drain()
            out.take()
            self.send(self.A, bytes([2, 1, 6]))
            self.radio.drain()
            self.assertEqual(out.take(), "")

    def test_computer_that_does_not_read_ends_the_raw_output(self):
        class Stuck:
            class buffer:
                @staticmethod
                def write(data):
                    shim.advance(500)

        with contextlib.redirect_stdout(Stuck()):
            self.radio.raw(True)
            for _ in range(5):
                self.send(self.A, bytes([2, 1, 6]))
            before = shim.clock["ms"]
            self.radio.drain()
        self.assertEqual(shim.clock["ms"] - before, 500)
        self.assertEqual(self.radio.packets, 5)


    def test_queue_is_processed_while_a_file_is_written(self):
        self.store.idle = self.radio.drain

        def rows():
            for i in range(200):
                self.send(self.A, bytes([2, 1, 6]))
                yield "%d\n" % i

        self.store.replace("csv_x.py", rows())
        self.assertEqual((self.radio.dropped, self.radio.packets), (0, 200))


    IRK = bytes.fromhex("ec0234a357c8ad05341010a60a397d9b")
    RPA = bytes.fromhex("7081940dfbaa")

    def pair(self, irk, addr=RPA, name="iPhone", done=True):
        """The events of one pairing in the order in which the firmware sends them."""
        self.radio.pair_advertise(name)
        self.radio._irq(1, (42, 1, addr))
        self.radio.drain()
        self.radio._irq(28, (42, done, False, False, 16))
        if done:
            self.radio.drain()
            self.assertEqual(self.radio.pair_mode, "adv")  # encrypted, the keys are still to come
            self.assertTrue(self.radio._irq(30, (11, memoryview(b"\x00" + self.A), memoryview(irk))))
            self.radio._irq(28, (42, True, False, True, 16))
        self.radio.drain()
        self.assertEqual(self.radio.pair_mode, "off")
        self.assertEqual(self.radio._ble.disconnected[-1], 42)

    def test_pairing_saves_the_irk(self):
        self.radio.start()
        self.pair(self.IRK)
        self.assertEqual(self.radio._ble.paired, [42])
        self.assertEqual(self.store.config["irk"], {"iPhone": self.IRK.hex()})
        self.pair(self.IRK, name="")  # the same phone again
        self.assertEqual(self.store.config["irk"], {"iPhone": self.IRK.hex()})
        self.pair(bytes(range(16)), self.A)  # another device must not replace the key
        self.assertEqual(self.store.config["irk"], {"iPhone": self.IRK.hex(), "Pair-1": bytes(range(16)).hex()})

    def test_pairing_without_a_usable_irk(self):
        self.radio.start()
        self.pair(bytes(16))
        self.assertIn("nemá IRK", self.radio.pair_msg)
        self.pair(bytes(range(16)))
        self.assertIn("nesedí", self.radio.pair_msg)
        self.pair(self.IRK, done=False)
        self.assertIn("nedokončilo", self.radio.pair_msg)
        self.assertEqual(self.store.config["irk"], {})

    def test_private_constants_stay_in_their_module(self):
        """const() names with an underscore do not exist in compiled modules, only the tests would see them."""
        import glob
        import re

        for path in glob.glob(os.path.join(shim.ROOT, "*.py")):
            with open(path) as f:
                found = re.findall(r"\b(?:identity|people|store|radio|portal|guard|api|app|ble_decode)\._[A-Z]\w*", f.read())
            self.assertEqual(found, [], path)

    def test_firmware_without_pairing(self):
        import api

        self.radio.can_pair = False
        self.radio.start()
        self.assertEqual(self.radio._ble.services, [])
        self.assertEqual(api.request("POST", "pair", {})[0], 400)
        self.assertEqual(self.radio.pair_mode, "off")

    def test_pair_stop_over_usb(self):
        import api

        self.radio.start()
        api.command("PAIR")
        self.assertEqual(self.radio.pair_mode, "adv")
        api.command("PAIR STOP")
        self.assertEqual(self.radio.pair_mode, "off")

    def test_pair_specific_device_and_timeout(self):
        self.radio.start()
        self.send(self.A, bytes([2, 1, 6]))
        self.radio.drain()
        import api

        status, _, body = api.request("POST", "pair", {"id": "BLE:c4:00:00:00:00:01"})
        self.assertEqual(status, 200)
        self.assertEqual(self.radio.pair_mode, "connect")
        self.assertEqual(self.radio._ble.connects[-1][:2], (1, self.A))
        for _ in range(16):
            shim.advance(1000)
            self.store.tick()
            self.radio.tick()
        self.assertEqual(self.radio.pair_mode, "off")
        self.assertEqual(self.radio._ble.connects[-1], (None,))
        self.assertTrue(self.radio.scanning)


class Buttons(Firmware):
    def play(self, *steps):
        """steps: (level of A, level of B, ms). Returns the nonzero results of both buttons."""
        a, b = shim.Pin(18), shim.Pin(19)
        shim.Pin.levels.update({18: steps[0][0], 19: steps[0][1]})
        self.addCleanup(shim.Pin.levels.clear)
        buttons = self.app.Button(a, b), self.app.Button(b, a)
        out = []
        for level_a, level_b, ms in steps:
            shim.Pin.levels.update({18: level_a, 19: level_b})
            for _ in range(ms // 5):
                shim.advance(5)
                out += [(name, held) for name, held in zip("AB", [x.held() for x in buttons]) if held]
        return out

    def test_press_and_long_press(self):
        self.assertEqual([name for name, _ in self.play((1, 1, 100), (0, 1, 200), (1, 1, 100))], ["A"])
        name, held = self.play((1, 1, 100), (1, 0, 1800), (1, 1, 100))[0]
        self.assertEqual(name, "B")
        self.assertAlmostEqual(held, 1800, delta=20)

    def test_bounces_count_once(self):
        steps = [(1, 1, 100)] + [(i % 2, 1, 10) for i in range(8)] + [(0, 1, 200)] + [(i % 2, 1, 10) for i in range(8)] + [(1, 1, 200)]
        self.assertEqual(len(self.play(*steps)), 1)

    def test_short_glitch_is_ignored(self):
        self.assertEqual(self.play((1, 1, 100), (0, 1, 20), (1, 1, 200)), [])

    def test_low_level_from_the_start_is_not_a_press(self):
        self.assertEqual(self.play((0, 1, 500), (1, 1, 200)), [])

    def test_wukong_switched_off_and_on_is_not_a_press(self):
        self.assertEqual(self.play((1, 1, 100), (0, 0, 3000), (1, 1, 200)), [])
        self.assertEqual(self.play((0, 0, 3000), (1, 1, 200)), [])
        self.assertEqual(self.play((1, 1, 100), (0, 1, 60), (0, 0, 3000), (0, 1, 60), (1, 1, 200)), [])


class Regular(Firmware):
    def run_for(self, seconds, addr=None):
        for _ in range(seconds):
            shim.advance(1000)
            if addr:
                self.send(addr, bytes([2, 1, 6]))
            self.radio.drain()
            if self.store.tick():
                self.app._second()

    def test_saving_and_history(self):
        self.radio.start()
        self.run_for(599, Radio.A)
        self.assertFalse(os.path.exists("csv_capture.py"))
        self.run_for(2, Radio.A)
        self.assertEqual(len(list(self.store.table("csv_capture.py"))), 1)
        self.run_for(300, Radio.A)
        self.assertEqual(len(list(self.store.table("csv_hist_0001.py"))), 1)

    def test_alerts(self):
        self.store.set_time(1790000000, "client")
        pid = self.people.add_person("Jan")
        self.people.set_alert(pid, True)
        self.people.assign([], "BLE:c4:00:00:00:00:01", pid)
        self.run_for(5, Radio.A)
        self.assertEqual(self.app._beeper.queue, [])  # it may have been here before the start
        self.run_for(400)
        self.run_for(1, Radio.A)
        self.assertEqual(len(self.app._beeper.queue), 6)
        rows = list(self.store.table("csv_presence.py"))
        self.assertEqual([(r["event"], r["id"], r["name"]) for r in rows], [("start", "P1", "Jan"), ("odchod", "P1", "Jan"), ("prichod", "P1", "Jan")])
        self.assertTrue(all(led == (0, 0, 0) for write in shim.NeoPixel.writes for led in write))

    def test_watching_can_be_switched_off_during_heavy_traffic(self):
        self.store.idle = lambda: (self.send(Radio.A, bytes([2, 1, 6])), self.radio.drain())
        self.run_for(5, Radio.A)
        import api

        row = "BLE:c4:00:00:00:00:01"
        self.assertEqual(json.loads("".join(api.request("POST", "alert", {"id": row, "on": "1"})[2]))["on"], True)
        self.run_for(5, Radio.A)
        self.assertEqual(json.loads("".join(api.request("POST", "alert", {"id": row, "on": "0"})[2]))["on"], False)
        self.run_for(5, Radio.A)
        self.assertEqual(self.people.alerts, {})

    def test_stop_during_the_start_keeps_the_saved_table(self):
        self.run_for(5, Radio.A)
        self.app._loaded = True
        self.app.stop()
        self.store = shim.power_on()
        import app

        app.stop()
        self.assertEqual(len(list(self.store.table("csv_capture.py"))), 1)

    def test_new_address_from_the_home_router(self):
        import api
        import portal

        self.app._is_ap = False
        self.app._net.isconnected = lambda: True
        self.run_for(61)
        self.assertEqual((portal.ip, api.status["ip"]), ("192.168.4.1", "192.168.4.1"))
        self.app._net.ifconfig = lambda: ("10.0.0.7", "", "", "")
        self.run_for(61)
        self.assertEqual((portal.ip, api.status["ip"]), ("10.0.0.7", "10.0.0.7"))
        self.assertIn("10.0.0.7", portal.names)

    def test_sound_can_be_off(self):
        self.store.config["sound"] = False
        self.app._beeper.play((1000, 100))
        self.assertEqual(self.app._beeper.queue, [])

    def test_beeper_ends_in_silence(self):
        self.app._beeper.play((1000, 100), (0, 50), (2000, 100))
        for _ in range(100):
            shim.advance(5)
            self.app._beeper.poll()
        self.assertEqual((self.app._beeper.length, self.app._beeper.queue), (0, []))

    def test_silent_radio_is_restarted(self):
        self.radio.start()
        scans = []
        ble = self.radio._ble
        scan = ble.gap_scan
        ble.gap_scan = lambda *args: scans.append(args) or scan(*args)
        self.run_for(119)
        self.assertEqual(scans, [])
        self.run_for(5)
        self.assertEqual(len(scans), 1)

    def home(self):
        """The own network runs and the home one is set. Returns the log of the calls."""
        calls = []
        self.store.config["wifi_ssid"] = "doma"
        self.stations = []
        self.joined = False
        test = self

        class Net(shim.WLAN):
            def active(self, *args):
                calls.append(("active", self.iface) + args)

            def connect(self, *args):
                calls.append(("connect", args[0]))

            def disconnect(self):
                calls.append(("disconnect",))

            def isconnected(self):
                return test.joined

            def status(self, *args):
                return test.stations

        self.app._net = Net("ap")
        wlan, self.app.network.WLAN = self.app.network.WLAN, lambda iface: Net("sta")
        self.addCleanup(setattr, self.app.network, "WLAN", wlan)
        self.app._ntp = lambda: calls.append(("ntp",))
        self.radio.start()
        return calls

    def test_return_to_the_home_network(self):
        calls = self.home()
        self.run_for(62)
        self.assertEqual(calls, [("active", "sta", True), ("connect", "doma")])
        self.assertTrue(self.app._is_ap)
        self.joined = True
        self.run_for(2)
        self.assertEqual(calls[2:], [("active", "ap", False), ("ntp",)])
        self.assertFalse(self.app._is_ap)
        self.assertEqual((self.app.api.status["mode"], self.app.api.status["ssid"]), ("STA", "doma"))

    def test_home_network_out_of_range(self):
        calls = self.home()
        self.run_for(200)
        self.assertEqual(calls.count(("connect", "doma")), 2)
        self.assertEqual(calls.count(("disconnect",)), 2)
        self.assertNotIn(("active", "ap", False), calls)
        self.assertTrue(self.app._is_ap)

    def test_phone_on_the_own_network_is_not_dropped(self):
        calls = self.home()
        self.stations = [(b"phone",)]
        self.run_for(200)
        self.assertEqual(calls, [])
        self.stations = []
        self.run_for(3)
        self.assertIn(("connect", "doma"), calls)
        self.stations = [(b"phone",)]
        self.joined = True  # it came while the home network was being joined
        self.run_for(3)
        self.assertEqual(calls[-1], ("disconnect",))
        self.assertTrue(self.app._is_ap)

    def test_window_with_a_wifi_client(self):
        scans = []
        self.radio._ble.gap_scan = lambda *args: scans.append(args)
        self.radio.start()
        self.radio.relax(True)
        self.radio.relax(True)
        self.radio.relax(False)
        self.assertEqual([s for s in scans if s[0] is not None], [(0, 40000, 30000, True), (0, 80000, 30000, True), (0, 40000, 30000, True)])

    def test_window_with_a_browser_in_the_home_network(self):
        import portal

        self.app._is_ap = False
        self.app._net.isconnected = lambda: True
        scans = []
        self.radio._ble.gap_scan = lambda *args: scans.append(args)
        self.radio.start()
        for _ in range(20):  # the page asks every 3 s and the connection is closed at once
            self.run_for(3, Radio.A)
            portal.last_sent = self.store.up
        self.assertTrue(self.radio.relaxed)
        self.run_for(20, Radio.A)
        self.assertFalse(self.radio.relaxed)
        self.assertEqual([s[1] for s in scans if s[0] is not None], [40000, 80000, 40000])

    def test_person_and_its_device_are_watched_at_once(self):
        ident = "BLE:c4:00:00:00:00:01"
        pid = self.people.add_person("Jan")
        self.people.assign([], ident, pid)
        self.people.set_alert(pid, True)
        self.people.set_alert(ident, True)
        self.run_for(700, Radio.A)
        rows = [(r["event"], r["id"]) for r in self.store.table("csv_presence.py")]
        self.assertEqual(sorted(rows), [("start", ident), ("start", pid)])
        self.run_for(301)
        rows = [(r["event"], r["id"]) for r in self.store.table("csv_presence.py")][2:]
        self.assertEqual(sorted(rows), [("odchod", ident), ("odchod", pid)])

    def test_passive_scan(self):
        scans = []
        self.radio._ble.gap_scan = lambda *args: scans.append(args)
        import api

        self.assertEqual(api.request("POST", "scan", {"mode": "passive"})[0], 200)
        self.assertEqual(scans[-1], (0, 40000, 30000, False))
        self.assertEqual(api.request("POST", "scan", {"mode": "x"})[0], 400)


PAGE_TEST = r"""
const fs = require("fs");
const script = fs.readFileSync(process.argv[1], "utf8").match(/<script>([\s\S]*)<\/script>/)[1];
const state = JSON.parse(fs.readFileSync(0, "utf8"));
const els = {};
const el = () => ({innerHTML: "", textContent: "", value: "", dataset: {}, classList: {contains: () => false}, contains: () => false});
global.document = {getElementById: id => els[id] || (els[id] = el()), addEventListener() {}, querySelector: () => null, getSelection: () => null};
global.fetch = async () => ({text: async () => JSON.stringify(state)});
global.setInterval = () => 0;
(0, eval)(script);
setTimeout(() => console.log(JSON.stringify(Object.fromEntries(Object.entries(els).map(([k, v]) => [k, v.innerHTML + v.textContent])))), 100);
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class Page(Firmware):
    def test_texts_from_the_air_are_escaped(self):
        import api

        evil = "\"><img src=x onerror=alert(1)>'&"
        pid = self.people.add_person(evil)
        self.people.persons[pid] = evil
        self.send(Radio.A, bytes([2, 1, 6]))
        self.radio.drain()
        r = self.identity.devices[Radio.A]
        for slot in ("_NAME", "_VENDOR", "_KIND", "_STABLE", "_LABEL"):
            r[getattr(self.identity, slot)] = evil
        r[self.identity._PID] = pid
        self.store.config["irk"] = {evil: ""}
        api.status = {"mode": evil, "ip": evil, "ssid": evil}
        state = "".join(api.state())
        self.assertGreater(state.count("onerror"), 9)
        args = ["node", "-e", PAGE_TEST, shim.ROOT + "/index.html"]
        shown = json.loads(subprocess.run(args, input=state.encode(), capture_output=True, check=True).stdout)
        for name in ("devs", "persons", "keys"):
            self.assertIn("&lt;img", shown[name])
            self.assertNotIn("<img", shown[name])


if __name__ == "__main__":
    unittest.main()
