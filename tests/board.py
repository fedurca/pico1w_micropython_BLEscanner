#!/usr/bin/env python3
"""Checks on the connected Pico with the firmware from this repository.

    python3 tests/board.py state          one line about the state
    python3 tests/board.py watch 10       the same every 30 s, then the lowest RAM and lost packets
    python3 tests/board.py restart        do the counts and the first times survive a restart
    python3 tests/board.py repl 10        does the board stay in the REPL after Ctrl-C without a reset
    python3 tests/board.py hang           does the watchdog restart a stuck program and keep the clock
    python3 tests/board.py phones 3       web clients simulated on the Pico itself
    python3 tests/board.py history        print the whole history
    python3 tests/board.py crash          print csv_crash.py
    python3 tests/board.py send <line>    send any command, for example HELP
"""
import datetime
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import serial  # noqa: E402
from upload_main import Pico, find_port  # noqa: E402

READY = b"USB: HELP\r\n"


def clock():
    return datetime.datetime.now().strftime("%H:%M:%S")


def say(*args):
    print(clock(), *args, flush=True)


def state(pico):
    t0 = time.monotonic()
    pico.ser.write(b"\nSTATE\n")
    pico.read_until(b"<<<\r\n", 20)
    t1 = time.monotonic()
    raw = pico.read_until(b"\r\n>>>", 20)[:-5]
    s = json.loads(raw.decode())
    s["_first"], s["_all"], s["_size"] = t1 - t0, time.monotonic() - t0, len(raw)
    s["rows"] = [dict(zip(s["cols"], row)) for row in s["rows"]]
    return s


def line(s):
    d = s["debug"]
    return "boot %d +%d s, pkt %d, ztraceno %d, chyb %d, radku %d, RAM %d, CSV %d, odpoved %.2f s %d B, utc %+.0f s, ticho %d s, err %r" % (
        s["boot"], s["uptime_s"], s["ble_pkt"], s["ble_dropped"], s["ble_errors"], len(s["rows"]), d["mem"], s["csv_bytes"],
        s["_all"], s["_size"], s["utc"] - time.time() if s["utc"] else float("nan"), d["silent_s"], d["err"])


def watch(pico, minutes, step=30):
    end = time.monotonic() + minutes * 60
    last = None
    low = 1 << 30
    while time.monotonic() < end:
        s = state(pico)
        low = min(low, s["debug"]["mem"])
        rate = (s["ble_pkt"] - last["ble_pkt"]) / max(1, s["uptime_s"] - last["uptime_s"]) if last else 0
        say(line(s), "%.0f/s" % rate)
        last = s
        time.sleep(step)
    say("nejmene RAM", low, "ztraceno %.3f %%" % (100 * last["ble_dropped"] / max(1, last["ble_dropped"] + last["ble_pkt"])))


def stop(pico):
    pico.ser.write(b"\x03")
    text = pico.read_until(b"Ctrl-D\r\n", 30)
    say("zastaveno:", text.decode("utf-8", "replace").strip().split("\n")[-1])
    pico.read_until(b">>> ", 10)


def start(pico):
    t0 = time.monotonic()
    pico.ser.write(b"\x04")
    text = pico.read_until(READY, 90).decode("utf-8", "replace")
    say("start za %.1f s" % (time.monotonic() - t0), [part for part in text.split("\r\n") if "boot" in part or "URL" in part])


def compare(a, b):
    """Counts and the first time of the devices before and after a restart."""
    old = {row["id"]: row for row in a["rows"]}
    new = {row["id"]: row for row in b["rows"]}
    same = lost = worse = 0
    for key, row in old.items():
        if key not in new:
            lost += 1
            continue
        if new[key]["packets"] >= row["packets"] and new[key]["first"] == row["first"]:
            same += 1
        else:
            worse += 1
            print("   jinak", key, row["packets"], "->", new[key]["packets"], row["first"], "->", new[key]["first"])
    say("pred %d radku, po %d, souhlasi %d, jinak %d, chybi %d" % (len(old), len(new), same, worse, lost))


def restart(pico):
    a = state(pico)
    say(line(a))
    stop(pico)
    start(pico)
    b = state(pico)
    say(line(b))
    compare(a, b)
    time.sleep(60)
    b = state(pico)
    say(line(b))
    compare(a, b)


def repl(pico, minutes):
    say(line(state(pico)))
    stop(pico)
    pico.ser.write(b"\r\nznacka = 4242\r\n")
    pico.read_until(b">>> ", 5)
    end = time.monotonic() + minutes * 60
    while time.monotonic() < end:
        time.sleep(30)
        pico.forget()
        pico.ser.write(b"print('Z', znacka)\r\n")
        text = pico.read_until(b">>> ", 5)
        if b"Z 4242" not in text:
            say("REPL se ztratil", text)
            return
    say("po %.0f min v REPL bez resetu" % minutes)
    start(pico)
    say(line(state(pico)))


HANG = """
import portal, store
real = portal.poll
def poll():
    if store.up > 40:
        print('ZASEKNUTI')
        while True:
            pass
    real()
portal.poll = poll
import guard
guard.run()
"""


def hang(pico):
    before = state(pico)
    say(line(before))
    pico.enter()
    pico.ser.write(HANG.encode() + b"\x04")
    pico.read_until(b"ZASEKNUTI\r\n", 90)
    say("smycka stoji")
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < 60:
            pico.ser.read(100)
    except (serial.SerialException, OSError) as exc:
        say("USB zmizelo po %.0f s (%s)" % (time.monotonic() - t0, type(exc).__name__))
    pico.close()
    while True:
        time.sleep(0.5)
        try:
            pico = Pico(find_port())
            break
        except (SystemExit, OSError):
            pass
    try:
        pico.read_until(READY, 60)
    except RuntimeError as exc:
        say("banner nezachycen", str(exc)[:80])
    s = state(pico)
    say(line(s))
    say("csv_crash:", crash(pico))
    pico.close()


PHONES = """
import portal, socket, time, gc
real = portal.poll
done = []
class Phone:
    def __init__(self, name, request, every):
        self.name, self.request, self.every = name, request, every
        self.sock = None
        self.next = time.ticks_add(time.ticks_ms(), every)
    def step(self):
        now = time.ticks_ms()
        if self.sock is None:
            if time.ticks_diff(now, self.next) < 0:
                return
            self.next = time.ticks_add(now, self.every)
            self.began = now
            self.size = 0
            self.sent = False
            self.sock = socket.socket()
            self.sock.setblocking(False)
            try:
                self.sock.connect((ADDRESS, 80))
            except OSError as e:
                if e.errno != 115:
                    self.end('connect %d' % e.errno)
            return
        age = time.ticks_diff(now, self.began)
        if age > 12000:
            return self.end('timeout')
        try:
            if not self.sent:
                if self.request:
                    self.sock.send(self.request)
                self.sent = True
                return
            data = self.sock.recv(1024)
        except OSError as e:
            if e.errno not in (11, 115, 128):
                self.end('error %d' % e.errno)
            return
        self.size += len(data)
        if not data:
            self.end('ok')
    def end(self, how):
        self.sock.close()
        self.sock = None
        done.append('%s %s %d ms %d B' % (self.name, how, time.ticks_diff(time.ticks_ms(), self.began), self.size))
def ask(path):
    return ('GET %s HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n' % (path, ADDRESS)).encode()
ADDRESS = '192.168.4.1'
phones = [Phone('A', ask('/api/state'), 3000), Phone('B', ask('/api/state'), 3100), Phone('page', ask('/'), 20000), Phone('idle', b'', 7000), Phone('history', ask('/api/history'), 30000)]
shown = 0
def poll():
    global shown
    real()
    for p in phones:
        p.step()
    if time.ticks_diff(time.ticks_ms(), shown) > 10000:
        shown = time.ticks_ms()
        print('WEB', '; '.join(done))
        done.clear()
portal.poll = poll
import guard
guard.run()
"""


def phones(pico, minutes):
    pico.enter()
    pico.ser.write(PHONES.encode() + b"\x04")
    pico.read_until(READY, 60)
    end = time.monotonic() + minutes * 60
    ask = 0
    buf = bytes(pico.buf)
    pico.buf.clear()
    while time.monotonic() < end:
        buf += pico.ser.read(max(1, pico.ser.in_waiting))
        *lines, buf = buf.split(b"\n")
        for row in lines:
            row = row.strip().decode("utf-8", "replace")
            if row.startswith("WEB"):
                say(row)
            elif row and '"rows"' not in row and row not in ("<<<", ">>>"):
                print("   ", row[:300])
            elif '"rows"' in row:
                s = json.loads(row)
                s["rows"] = [dict(zip(s["cols"], r)) for r in s["rows"]]
                s["_first"] = s["_all"] = 0
                s["_size"] = len(row)
                say(line(s), "http", s["debug"]["http"], "spojeni", s["debug"]["clients"])
        if time.monotonic() > ask:
            ask = time.monotonic() + 15
            pico.ser.write(b"\nSTATE\n")
    pico.enter()
    pico.start()
    pico.read_until(READY, 60)
    pico.command("TIME %d" % time.time())
    say("zpet normalni beh")


def crash(pico):
    pico.ser.write(b"\nDOWNLOAD csv_crash.py\n")
    pico.read_until(b"<<<\r\n", 20)
    return pico.read_until(b"\r\n>>>", 20)[:-5].decode()


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    what = sys.argv[1]
    minutes = float(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].replace(".", "").isdigit() else 0
    pico = Pico(find_port())
    pico.forget()
    if what == "state":
        s = state(pico)
        say(line(s))
        print(json.dumps({k: v for k, v in s.items() if k not in ("rows", "cols")}, ensure_ascii=False))
        print("persons", s["persons"])
    elif what == "watch":
        watch(pico, minutes or 10)
    elif what == "restart":
        restart(pico)
    elif what == "repl":
        repl(pico, minutes or 10)
    elif what == "hang":
        hang(pico)
        return
    elif what == "phones":
        phones(pico, minutes or 3)
    elif what == "send":
        print(pico.command(" ".join(sys.argv[2:])))
    elif what == "crash":
        print(crash(pico))
    elif what == "history":
        pico.ser.write(b"\nHISTORY\n")
        pico.read_until(b"<<<\r\n", 20)
        print(pico.read_until(b"\r\n>>>", 120)[:-5].decode().replace("\r\n", "\n"))
    pico.close()


if __name__ == "__main__":
    main()
