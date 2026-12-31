#!/usr/bin/env python3
"""Back up the Pico, upload the firmware over USB and restart it.

    python3 upload_main.py             back up, compile, upload what has changed, restart
    python3 upload_main.py --backup    only copy the files from the Pico to backup/

The modules are compiled to .mpy, because the Pico does not have enough RAM to compile them itself. The
compiler must have the same version as MicroPython on the board:

    python3 -m pip install --target .tools mpy-cross==1.29.0.post2

config.json holds the Wi-Fi passwords and the settings, so it is not in the repository. Copy it from
config.example.json. It is uploaded only when the Pico has none, so the settings made on the web are never
overwritten.
"""

import argparse
import ast
import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import time

import serial
from serial.tools import list_ports

HERE = pathlib.Path(__file__).resolve().parent
BACKUP_DIR = HERE / "backup"
MODULES = [
    "store", "people", "ble_decode", "ble_extra", "identity", "radio", "portal", "api", "app", "guard", "qr_console",
]
CONFIG = "config.json"
# A .py file would be used instead of the .mpy of the same name. The old history is in backup/.
OBSOLETE = [name + ".py" for name in MODULES] + ["csv_rssi_history.py"]
PICO_VID = 0x2E8A
CHUNK = 512


def find_port():
    for port in list_ports.comports():
        if port.vid == PICO_VID:
            return port.device.replace("/dev/tty.", "/dev/cu.")
    raise SystemExit("Pico neni pripojene pres USB")


class Pico:
    """Raw REPL link. Every read stops at the prompt instead of waiting for a timeout."""

    def __init__(self, port):
        self.ser = serial.Serial(port, 115200, timeout=0.1, write_timeout=5)
        self.buf = bytearray()

    def read_until(self, token, timeout):
        """Return everything up to the token. What came after it waits for the next call."""
        deadline = time.monotonic() + timeout
        while token not in self.buf:
            if time.monotonic() > deadline:
                raise RuntimeError("timeout, cekam na %r, mam %r" % (token, bytes(self.buf[-200:])))
            self.buf += self.ser.read(max(1, self.ser.in_waiting))
        end = self.buf.index(token) + len(token)
        out = bytes(self.buf[:end])
        del self.buf[:end]
        return out

    def forget(self):
        """Throw away everything that has come so far."""
        self.ser.reset_input_buffer()
        self.buf.clear()

    def enter(self):
        """Stop the running program and soft reset into an empty raw REPL (main.py does not start)."""
        self.ser.write(b"\r\x03\x03")
        time.sleep(0.3)
        self.forget()
        self.ser.write(b"\r\x01")
        # The firmware saves its data first, so the prompt can take a few seconds.
        self.read_until(b"raw REPL; CTRL-B to exit\r\n>", 30)
        self.ser.write(b"\x04")
        self.read_until(b"raw REPL; CTRL-B to exit\r\n>", 10)

    def run(self, code, timeout=15):
        self.ser.write(code.encode("utf-8") + b"\x04")
        reply = self.read_until(b"\x04>", timeout)
        if not reply.startswith(b"OK"):
            raise RuntimeError("raw REPL: %r" % reply[:200])
        out, err = reply[2:-2].split(b"\x04", 1)
        if err.strip():
            raise RuntimeError(err.decode("utf-8", "replace"))
        return out.decode("utf-8", "replace")

    def listing(self):
        code = "import os\nprint([(n[0],n[3]) for n in os.ilistdir('/') if n[1]==0x8000])\n"
        return dict(ast.literal_eval(self.run(code)))

    def digests(self, names):
        """SHA-256 of the files that exist."""
        code = (
            "import hashlib,ubinascii\n"
            "for n in %r:\n"
            "    try:\n"
            "        with open(n,'rb') as f:\n"
            "            h=hashlib.sha256()\n"
            "            while True:\n"
            "                b=f.read(512)\n"
            "                if not b:\n"
            "                    break\n"
            "                h.update(b)\n"
            "        print(n,ubinascii.hexlify(h.digest()).decode())\n"
            "    except OSError:\n"
            "        pass\n"
        ) % (list(names),)
        return dict(line.split() for line in self.run(code, 30).splitlines())

    def get(self, name):
        code = (
            "import sys,ubinascii\n"
            "with open(%r,'rb') as f:\n"
            "    while True:\n"
            "        b=f.read(768)\n"
            "        if not b:\n"
            "            break\n"
            "        sys.stdout.write(ubinascii.b2a_base64(b))\n"
        ) % name
        return base64.b64decode(self.run(code, 60))

    def put(self, name, data):
        """Write to a temporary name; the old file is replaced only when the hash agrees."""
        tmp = name + ".new"
        self.run("f=open(%r,'wb')\nw=f.write\n" % tmp)
        for i in range(0, len(data), CHUNK):
            self.run("w(%r)\n" % data[i : i + CHUNK])
        self.run("f.close()\n")
        if self.digests([tmp]).get(tmp) != hashlib.sha256(data).hexdigest():
            raise RuntimeError("%s: nesedi otisk, stary soubor zustal" % name)
        self.run("import os\nos.rename(%r,%r)\n" % (tmp, name))

    def start(self):
        """Leave raw REPL and soft reset, which starts main.py."""
        self.ser.write(b"\x02")
        time.sleep(0.1)
        self.ser.write(b"\x04")
        time.sleep(0.3)

    def command(self, line, timeout=20):
        """Send a command to the running firmware and return its JSON reply.

        The firmware writes b"<<<\n" ... b"\n>>>\n". The printed banner has \r\n, the replies do not.
        """
        self.ser.write(b"\n" + line.encode() + b"\n")
        self.read_until(b"<<<\n", timeout)
        return json.loads(self.read_until(b"\n>>>\n", timeout)[:-5].decode())

    def close(self):
        self.ser.close()


def backup(pico):
    target = BACKUP_DIR / time.strftime("%Y%m%d-%H%M%S")
    target.mkdir(parents=True)
    names = pico.listing()
    for name, size in sorted(names.items()):
        data = pico.get(name)
        if len(data) != size:
            raise RuntimeError("zaloha %s: %d z %d B" % (name, len(data), size))
        (target / name).write_bytes(data)
    print("zaloha %d souboru, %d B -> %s" % (len(names), sum(names.values()), target.relative_to(HERE)))
    return target


def build():
    """Compile the modules. Returns {file name: content} in the order of the upload, main.py is the last."""
    sys.path.insert(0, str(HERE / ".tools"))
    try:
        import mpy_cross
    except ImportError:
        raise SystemExit("chybi prekladac: python3 -m pip install --target .tools mpy-cross==1.29.0.post2")
    files = {}
    with tempfile.TemporaryDirectory() as folder:
        for name in MODULES:
            out = pathlib.Path(folder) / (name + ".mpy")
            args = ["-march=armv6m", "-s", name + ".py", "-o", str(out), str(HERE / (name + ".py"))]
            job = mpy_cross.run(*args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            text = job.communicate()[0].decode()
            if job.returncode:
                raise RuntimeError("preklad %s.py: %s" % (name, text.strip()))
            files[name + ".mpy"] = out.read_bytes()
    for name in ("index.html", "main.py"):
        files[name] = (HERE / name).read_bytes()
    return files


def upload(pico):
    files = build()
    present = pico.listing()
    if CONFIG not in present:
        if not (HERE / CONFIG).exists():
            pico.start()
            raise RuntimeError("chybi config.json, zkopiruj config.example.json a dopln hesla")
        data = (HERE / CONFIG).read_bytes()
        json.loads(data)
        files = {CONFIG: data, **files}
    same = pico.digests(name for name in files if name in present)
    for name, data in files.items():
        if same.get(name) == hashlib.sha256(data).hexdigest():
            continue
        pico.put(name, data)
        print("nahrano %s, %d B" % (name, len(data)))
    old = [name for name in OBSOLETE if name in present]
    if old:
        pico.run("import os\nfor n in %r:\n    os.remove(n)\n" % old)
        print("smazano", ", ".join(old))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", help="seriovy port, jinak se najde sam")
    parser.add_argument("--backup", action="store_true", help="jen zaloha, nic nenahravat")
    args = parser.parse_args()

    t0 = time.monotonic()
    pico = Pico(args.port or find_port())
    try:
        pico.enter()
        backup(pico)
        if not args.backup:
            upload(pico)
        pico.start()
        if not args.backup:
            print("cekam na start firmwaru")
            pico.read_until(b"USB: HELP\r\n", 60)
            pico.command("TIME %d" % time.time())
    finally:
        pico.close()
    print("hotovo za %.1f s" % (time.monotonic() - t0))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as exc:
        print("CHYBA:", exc, file=sys.stderr)
        sys.exit(1)
