"""HTTP server, captive portal, commands and the main loop on the Mac, against stored packets."""

import http.client
import json
import socket
import struct
import threading
import time as real_time
import unittest

import shim

PORT = 18080


class Server(unittest.TestCase):
    """Runs the real portal and API. The loop is driven by a thread, like the main loop on the board."""

    def setUp(self):
        shim.flash()
        with open(shim.ROOT + "/tests/data/boot53/csv_capture.py", "rb") as f:
            data = f.read()
        with open("csv_capture.py", "wb") as f:
            f.write(data)
        with open(shim.ROOT + "/index.html", "rb") as f:
            page = f.read()
        with open("index.html", "wb") as f:
            f.write(page)
        self.known = data.count(b"\n") - 1
        self.store = shim.power_on()
        import api
        import identity
        import people
        import portal

        self.api, self.identity, self.people, self.portal = api, identity, people, portal
        people.load()
        identity.load()
        api.save = identity.save
        api.status = {"mode": "AP", "ip": "127.0.0.1"}
        portal.set_address("127.0.0.1", "wukong")
        portal.start(api.web, False, PORT)
        self.running = True
        self.worst = 0
        self.thread = threading.Thread(target=self.loop)
        self.thread.start()

    def tearDown(self):
        self.running = False
        self.thread.join()
        for client in list(self.portal.clients):
            self.portal._close(client)
        self.portal._listener.close()

    def loop(self):
        while self.running:
            start = real_time.perf_counter()
            self.portal.poll()
            self.worst = max(self.worst, real_time.perf_counter() - start)
            shim.advance(1)
            real_time.sleep(0.001)

    def ask(self, method, path, headers=None, host="127.0.0.1"):
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
        conn.request(method, path, headers=dict({"Host": host}, **(headers or {})))
        reply = conn.getresponse()
        body = reply.read()
        conn.close()
        return reply.status, body, reply

    def post(self, path, **headers):
        status, body, _ = self.ask("POST", path, {"X-Wukong": "1", **{k.replace("_", "-"): v for k, v in headers.items()}})
        return status, json.loads(body) if body else None

    def state(self):
        status, body, _ = self.ask("GET", "/api/state")
        self.assertEqual(status, 200)
        state = json.loads(body)
        state["table"] = [dict(zip(state["cols"], row)) for row in state["rows"]]
        return state

    def test_page_and_state(self):
        status, body, _ = self.ask("GET", "/")
        self.assertEqual((status, body[:15]), (200, b"<!DOCTYPE html>"))
        state = self.state()
        self.assertEqual(len(state["table"]), self.known)
        self.assertTrue(all(len(row) == len(state["cols"]) for row in state["rows"]))

    def test_two_clients_at_once_and_idle_connections(self):
        idle = [socket.create_connection(("127.0.0.1", PORT)) for _ in range(3)]
        results = []

        def client():
            for _ in range(10):
                results.append(len(self.state()["rows"]))

        threads = [threading.Thread(target=client) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for sock in idle:
            sock.close()
        self.assertEqual(results, [self.known] * 20)

    def test_slow_client_does_not_block(self):
        slow = socket.create_connection(("127.0.0.1", PORT))
        slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        slow.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        real_time.sleep(0.2)
        self.assertEqual(len(self.state()["rows"]), self.known)
        slow.close()
        self.assertLess(self.worst, 0.2)

    def test_changes_need_post_and_header(self):
        self.assertEqual(self.ask("GET", "/api/person?name=Jan")[0], 405)
        self.assertEqual(self.ask("POST", "/api/person?name=Jan")[0], 403)
        self.assertEqual(self.ask("POST", "/api/person?name=Jan", {"X-Wukong": "1"}, host="zly.example")[0], 403)
        self.assertEqual(self.people.persons, {})
        self.assertEqual(self.post("/api/person?name=Jan"), (200, {"ok": 1, "id": "P1"}))

    def test_pin(self):
        self.store.config["pin"] = "2468"
        self.assertTrue(self.state()["pin"])
        self.assertNotIn(b"2468", self.ask("GET", "/api/state")[1])
        self.assertEqual(self.post("/api/person?name=Jan")[0], 403)
        self.assertEqual(self.post("/api/person?name=Jan", X_Pin="2468")[0], 200)
        for _ in range(5):
            self.assertEqual(self.post("/api/person?name=Eva", X_Pin="1")[0], 403)
        self.assertEqual(self.post("/api/person?name=Eva", X_Pin="2468")[0], 403)

    def test_czech_names_and_html(self):
        status, reply = self.post("/api/person?name=%C5%BDofie%20%3Cb%3E")
        self.assertEqual((status, self.people.persons[reply["id"]]), (200, "Žofie <b>"))
        row = [r for r in self.state()["table"] if r["name"] == "EF-R350913"][0]
        self.post("/api/label?id=%s&text=nab%%C3%%ADje%%C4%%8Dka" % row["id"])
        self.post("/api/assign?id=%s&person=%s" % (row["id"], reply["id"]))
        row = [r for r in self.state()["table"] if r["name"] == "EF-R350913"][0]
        self.assertEqual((row["label"], row["person"]), ("nabíječka", "Žofie <b>"))
        self.assertEqual(self.people.owner, {"SN:R351ZEB5HG7A0913": "P1"})
        self.post("/api/person?id=P1&delete=1")
        self.assertEqual((self.people.persons, self.people.owner), ({}, {}))

    def test_wrong_irk_is_refused_and_not_saved(self):
        for key in ("abc", "zz" * 16, "ec0234a357c8ad05", "AAAAAAAAAAAAAAAA", "%C5%BE" * 32):
            status, reply = self.post("/api/irk?name=x&key=" + key)
            self.assertEqual((status, reply["ok"]), (400, 0), key)
        self.assertEqual(self.store.config["irk"], {})
        self.assertEqual(self.post("/api/irk?name=x&key=ec0234a357c8ad05341010a60a397d9b"), (200, {"ok": 1, "irk": ["x"]}))
        self.assertEqual(self.post("/api/irk?name=x&key=1")[0], 400)
        self.post("/api/irk?name=x&key=%20ec0234a357c8ad05341010a60a397d9b%0A")
        self.assertEqual(self.store.config["irk"], {"x": "ec0234a357c8ad05341010a60a397d9b"})
        self.assertEqual(self.post("/api/irk?name=x"), (200, {"ok": 1, "irk": []}))

    def test_state_tells_the_room_for_csv(self):
        state = self.state()
        self.assertEqual(state["fs_total"], 868352)
        self.assertEqual(state["csv_limit"], state["csv_bytes"] + state["fs_free"] - 868352 // 5)

    def test_download_only_known_files(self):
        self.identity.save()
        status, body, _ = self.ask("GET", "/api/download?file=csv_capture.py")
        self.assertEqual((status, body.count(b"\n")), (200, self.known + 1))
        for name in ("config.json", "main.py", "../config.json", "/config.json", "csv_x.py", ""):
            self.assertEqual(self.ask("GET", "/api/download?file=" + name)[0], 404, name)

    def test_history_with_time(self):
        self.store.set_time(1790000000, "client")
        self.store.replace(self.store.DEVICES, [
            "dev,id,vendor,kind,name,first_boot,first_uptime\n",
            "3,IRK:iPhone,Apple,Nearby,,1,0\n",
            "4,BLE:aa:bb:cc:dd:ee:ff,Apple,Nearby,,1,0\n",
        ])
        self.store.add_history(["1,60,3,5,-70,-65,-60,1\n", "1,90,4,2,-80,-75,-70,1\n", "1,120,Nearby,5,,,,4\n"])
        rows = self.ask("GET", "/api/history")[1].decode().strip().split("\n")
        self.assertEqual(len(rows), 4)
        self.assertTrue(rows[1].startswith("1790000060,1,60,3,"))
        paired = self.ask("GET", "/api/history?paired=1")[1].decode().strip().split("\n")
        self.assertEqual(len(paired), 2)
        self.assertTrue(paired[1].startswith("1790000060,1,60,3,"))

    def test_clear_needs_confirmation(self):
        self.assertEqual(self.post("/api/clear?what=devices")[0], 400)
        self.assertEqual(len(self.state()["rows"]), self.known)
        self.assertEqual(self.post("/api/clear?what=devices&confirm=yes")[0], 200)
        self.assertEqual(self.state()["rows"], [])

    def test_captive_portal(self):
        status, _, reply = self.ask("GET", "/generate_204", host="connectivitycheck.gstatic.com")
        self.assertEqual((status, reply.getheader("Location")), (302, "http://127.0.0.1/"))
        self.ask("GET", "/")
        self.assertEqual(self.ask("GET", "/generate_204", host="connectivitycheck.gstatic.com")[0], 204)
        status, body, _ = self.ask("GET", "/hotspot-detect.html", host="captive.apple.com")
        self.assertIn(b"Success", body)

    def test_dns(self):
        question = b"\x07captive\x05apple\x03com\x00"
        query = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + question + b"\x00\x01\x00\x01"
        answer = self.portal.dns_answer(query)
        self.assertEqual(answer[-4:], bytes((127, 0, 0, 1)))
        self.assertEqual(self.portal.dns_answer(query[:-4] + b"\x00\x1c\x00\x01")[6:8], b"\0\0")
        for cut in range(len(query)):
            self.portal.dns_answer(query[:cut])

    def test_broken_requests(self):
        for raw in (b"\r\n\r\n", b"GET\r\n\r\n", b"\xff\xfe\x00\r\n\r\n", b"GET /%zz?%=&&a HTTP/1.1\r\n:\r\nHost:\r\n\r\n", b"A" * 5000):
            sock = socket.create_connection(("127.0.0.1", PORT))
            try:
                sock.sendall(raw)
                sock.settimeout(2)
                while sock.recv(4096):
                    pass
            except (ConnectionError, socket.timeout):
                pass
            sock.close()
        self.assertEqual(len(self.state()["rows"]), self.known)


class FullBuffer(unittest.TestCase):
    """A socket that reports a full buffer by 0 or None instead of EAGAIN."""

    def test_connection_waits_and_then_ends(self):
        shim.flash()
        shim.power_on()
        import portal

        for answer in (0, None):
            class Sock:
                results = [3, answer, answer, 100]

                def send(self, view):
                    return self.results.pop(0) if self.results else answer

            client = portal.Client(Sock(), "10.0.0.2")
            client.body = iter(["abcdef", "ghi"])
            self.assertTrue(portal._work(client, shim.ticks_ms()))
            self.assertEqual(bytes(client.view), b"def")
            shim.advance(6000)
            self.assertTrue(portal._work(client, shim.ticks_ms()))
            self.assertEqual(bytes(client.view), b"def")
            shim.advance(5000)
            Sock.results = []
            self.assertFalse(portal._work(client, shim.ticks_ms()))


class OpenFiles(unittest.TestCase):
    """The Pico has no reference counting, so every file must be closed explicitly."""

    def setUp(self):
        shim.flash()
        self.store = shim.power_on()
        import api
        import portal

        self.api, self.portal = api, portal
        self.store.add_history(["1,%d,3,5,-70,-65,-60,1\n" % i for i in range(400)])
        portal.set_address("10.0.0.1", "wukong")
        self.files = []  # keeps the files alive, so only close() can close them
        self.lines = []

        def opened(*args):
            self.files.append(open(*args))
            return self.files[-1]

        read = self.store.lines

        def lines(path):
            self.lines.append(read(path))
            return self.lines[-1]

        api.open = self.store.open = opened
        self.store.lines = lines

    def test_interrupted_download(self):
        for path in ("/api/history", "/api/download?file=csv_hist_0001.py"):
            self.files.clear()

            class Sock:
                def send(self, view):
                    return min(len(view), 50)

                def close(self):
                    pass

            self.portal._handler = self.api.web
            client = self.portal.Client(Sock(), "10.0.0.2")
            client.request = b"GET %s HTTP/1.1\r\n\r\n" % path.encode()
            client.body = self.portal._respond(client)
            self.portal.clients.append(client)
            for _ in range(5):
                self.assertTrue(self.portal._work(client, shim.ticks_ms()))
            self.assertEqual([f.closed for f in self.files], [False], path)
            self.portal._close(client)
            self.assertEqual([f.closed for f in self.files], [True], path)

    def test_computer_that_stops_reading(self):
        import contextlib

        class Stuck:
            class buffer:
                count = 0

                @classmethod
                def write(cls, data):
                    cls.count += 1
                    if cls.count > 3:
                        shim.advance(500)

        for line in ("HISTORY", "DOWNLOAD csv_hist_0001.py"):
            self.files.clear()
            Stuck.buffer.count = 0
            with contextlib.redirect_stdout(Stuck()):
                self.api.command(line)
            self.assertEqual([f.closed for f in self.files], [True], line)


class Clock(unittest.TestCase):
    def test_overflow_between_two_reads(self):
        shim.flash()
        shim.power_on()
        import guard

        class Timer:
            reads = [(0x40054024, 0), (0x40054028, 5), (0x40054024, 1), (0x40054024, 1), (0x40054028, 6), (0x40054024, 1)]

            def __getitem__(self, address):
                expected, value = self.reads.pop(0)
                assert address == expected
                return value

        guard.mem32 = Timer()
        self.assertEqual(guard._powered(), ((1 << 32) + 6) // 1000000)


class Program(unittest.TestCase):
    """The whole firmware started by guard.run(), with USB instead of the web."""

    def setUp(self):
        shim.flash()
        self.out = shim.Stdout()
        self.usb = shim.Stdin()
        self.addCleanup(setattr, shim.sys, "stdin", shim.sys.stdin)
        shim.sys.stdin = self.usb

    def run_firmware(self, seconds, script=(), fail=None):
        """script: {second: command}. The run ends with Ctrl-C."""
        import contextlib

        shim.Timer.active.clear()
        for name in shim.FIRMWARE:
            shim.sys.modules.pop(name, None)
        shim.clock["ms"] = 1000
        import guard
        import portal

        sent = dict(script)
        start = portal.start
        portal.start = lambda handler, captive: start(handler, False, 0)
        steps = [0]

        def sleep_ms(ms):
            shim.clock["ms"] += 250
            for timer in shim.Timer.active:
                if shim.clock["ms"] % 2000 == 0:
                    timer.callback(timer)
            steps[0] += 1
            second = shim.clock["ms"] // 1000
            if second in sent and steps[0] > 4:
                self.usb.type(sent.pop(second) + "\r\n")
            if fail and second == fail[0]:
                raise fail[1]
            if second > seconds:
                raise KeyboardInterrupt

        saved = shim.time.sleep_ms
        shim.time.sleep_ms = sleep_ms
        try:
            with contextlib.redirect_stdout(self.out):
                guard.run()
        finally:
            shim.time.sleep_ms = saved
            if portal._listener:
                portal._listener.close()
        return self.out.take()

    def replies(self, text):
        return [json.loads(part.split("\n>>>")[0]) for part in text.split("<<<\n")[1:]]

    def test_commands_over_usb_and_clean_stop(self):
        text = self.run_firmware(40, {
            5: "TIME 1790000000", 6: "PERSON Žofie", 7: "HELP", 8: "STATE", 9: "SCAN passive", 10: "GET /api/files",
            11: "POST /api/sound?on=0", 12: "nesmysl", 13: "CONFIG pin 1357", 14: "BLE 0", 15: "BLE", 16: "LABEL BLE:xx y",
        })
        replies = self.replies(text)
        self.assertEqual(len(replies), 12)
        self.assertAlmostEqual(replies[0]["utc"], 1790000000, delta=1)  # whole seconds of the uptime
        self.assertEqual(replies[3]["persons"], [["P1", "Žofie", False, []]])
        self.assertEqual(replies[4], {"scan": "passive", "ok": 1})
        self.assertEqual(replies[6], {"sound": False, "ok": 1})
        self.assertEqual((replies[9], replies[10]), ({"ble": False, "ok": 1}, {"ble": True, "ok": 1}))
        self.assertEqual(replies[11]["ok"], 0)
        self.assertIn("WIFI SSID", text)
        self.assertIn("Zastaveno", text)
        self.assertEqual(shim.Timer.active, [])
        self.assertEqual(shim.mem32[0x40058000] >> 30 & 1, 0)
        with open("config.json") as f:
            config = json.load(f)
        self.assertEqual((config["scan"], config["pin"]), ("passive", "1357"))
        self.assertTrue(all(led == (0, 0, 0) for write in shim.NeoPixel.writes for led in write))

    def test_crash_is_recorded_and_restarts(self):
        for _ in range(2):
            with self.assertRaises(shim.Reset):
                self.run_firmware(100, fail=(20, MemoryError("zkouska")))
        text = self.run_firmware(100, fail=(20, MemoryError("zkouska")))
        with open("csv_crash.py") as f:
            rows = f.read().split("\n")
        self.assertEqual(len(rows), 5)
        self.assertIn("MemoryError", rows[1])
        self.assertIn("zustavam v REPL", text)

    def test_time_survives_a_clean_stop(self):
        def powered(ms):
            shim.mem32[0x40054028] = ms * 1000

        shim.mem32.clear()
        powered(40000)
        self.run_firmware(30, {5: "TIME 1790000000"})
        with open("csv_boots.py") as f:
            stopped = int(f.read().split("\n")[1].split(",")[1]) + 31 - 1
        powered(100000)  # a minute later, still powered on
        text = self.run_firmware(20, {10: "STATE"})
        self.assertAlmostEqual(self.replies(text)[0]["utc"], stopped + 60 + 10, delta=3)
        shim.mem32[0x4005800C] = 0x17570000
        shim.mem32[0x40058014] = 500
        powered(2000)  # the timer went back, so there was a hardware reset
        text = self.run_firmware(20, {10: "STATE"})
        self.assertEqual(self.replies(text)[0]["utc"], 0)

    def test_time_survives_a_hang(self):
        self.run_firmware(30, {5: "TIME 1790000000"})
        shim.mem32[0x4005800C] = 0x17550002
        shim.mem32[0x40058018] = 1
        shim.mem32[0x40058010] = 1789999995
        shim.mem32[0x40058014] = 500
        text = self.run_firmware(20, {10: "STATE"})
        self.assertAlmostEqual(self.replies(text)[0]["utc"], 1790000505, delta=3)
        with open("csv_crash.py") as f:
            self.assertIn("1,500,zaseknuti: web", f.read())


if __name__ == "__main__":
    unittest.main()
