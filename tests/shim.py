"""Stand-ins for the MicroPython modules, so the firmware can be tested on the Mac.

Import this file before any firmware module. The clock is manual: tests move it with advance().
"""

import atexit
import binascii
import gc
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TICKS_PERIOD = 1 << 30
clock = {"ms": 1000, "epoch": 0}


def advance(ms):
    clock["ms"] += ms


def _module(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    sys.modules[name] = mod
    return mod


def ticks_ms():
    return clock["ms"] % TICKS_PERIOD


def ticks_diff(a, b):
    half = TICKS_PERIOD // 2
    return (a - b + half) % TICKS_PERIOD - half


def ticks_add(a, b):
    return (a + b) % TICKS_PERIOD


time.ticks_ms = ticks_ms
time.ticks_diff = ticks_diff
time.ticks_add = ticks_add
time.sleep_ms = advance
time.time = lambda: clock["epoch"] + clock["ms"] // 1000
time.localtime = time.gmtime
gc.mem_free = lambda: 80000
gc.mem_alloc = lambda: 100000
gc.threshold = lambda n: None


def print_exception(exc, out=None):
    (out or sys.stdout).write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))


sys.print_exception = print_exception


class Pin:
    IN = 0
    OUT = 1
    PULL_UP = 1
    levels = {}

    def __init__(self, num, *args, **kwargs):
        self.num = num

    def value(self, *args):
        return Pin.levels.get(self.num, 1)


class PWM:
    log = []

    def __init__(self, pin, **kwargs):
        self.pin = pin

    def duty_u16(self, value):
        PWM.log.append(value)

    def freq(self, value):
        pass


class RTC:
    def datetime(self, value=None):
        pass


class NeoPixel(list):
    writes = []

    def __init__(self, pin, n):
        super().__init__([(9, 9, 9)] * n)

    def fill(self, color):
        self[:] = [color] * len(self)

    def write(self):
        NeoPixel.writes.append(list(self))


class BLE:
    """Records scan requests. Tests call the handler directly to deliver packets."""

    def __init__(self):
        self.on = False
        self.handler = None
        self.scans = []
        self.configs = []
        self.services = []
        self.advs = []
        self.connects = []
        self.paired = []
        self.disconnected = []

    def active(self, on=None):
        if on is not None:
            self.on = on
        return self.on

    def irq(self, handler):
        self.handler = handler

    def config(self, *args, **kwargs):
        self.configs.append((args, kwargs))

    def gatts_register_services(self, services):
        self.services.append(services)

    def gap_scan(self, *args):
        self.scans.append(args)

    def gap_advertise(self, *args, **kwargs):
        self.advs.append((args, kwargs))

    def gap_connect(self, *args):
        self.connects.append(args)

    def gap_disconnect(self, handle):
        self.disconnected.append(handle)

    def gap_pair(self, handle):
        self.paired.append(handle)


class WLAN:
    def __init__(self, iface):
        self.iface = iface

    def active(self, *args):
        return True

    def scan(self):
        return []

    def config(self, *args, **kwargs):
        return None

    def ifconfig(self, *args):
        return ("192.168.4.1", "255.255.255.0", "192.168.4.1", "192.168.4.1")

    def isconnected(self):
        return False

    def connect(self, *args):
        pass

    def disconnect(self):
        pass

    def status(self, *args):
        return []


class WDT:
    """Remembers when it was fed. The tests decide whether it would have bitten."""

    fed = []

    def __init__(self, timeout):
        self.timeout = timeout
        WDT.fed.append(clock["ms"])

    def feed(self):
        WDT.fed.append(clock["ms"])


class Timer:
    PERIODIC = 1
    active = []

    def __init__(self, period, mode, callback, hard):
        self.period = period
        self.callback = callback
        Timer.active.append(self)

    def deinit(self):
        if self in Timer.active:
            Timer.active.remove(self)


class Reset(BaseException):
    """machine.reset() was called."""


def reset():
    raise Reset


class Aes:
    """AES-ECB made by the openssl command, only encryption."""

    def __init__(self, key, mode):
        self.key = bytes(key)

    def encrypt(self, data):
        cmd = ["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", self.key.hex()]
        return subprocess.run(cmd, input=bytes(data), capture_output=True, check=True).stdout


class Mem32(dict):
    def __missing__(self, key):
        return 0


mem32 = Mem32()
_module("micropython", const=lambda x: x, alloc_emergency_exception_buf=lambda n: None, kbd_intr=lambda n: None)
_module("machine", Pin=Pin, PWM=PWM, RTC=RTC, WDT=WDT, Timer=Timer, mem32=mem32, reset=reset)
_module("cryptolib", aes=Aes)
_module("neopixel", NeoPixel=NeoPixel)
_module("bluetooth", BLE=BLE, UUID=lambda x: x)
_module("network", WLAN=WLAN, STA_IF=0, AP_IF=1, hostname=lambda *a: None)
_module("ntptime", settime=lambda: None, host="", time=lambda: 1790000000)
_module(
    "ubinascii",
    hexlify=binascii.hexlify,
    unhexlify=binascii.unhexlify,
    crc32=binascii.crc32,
    a2b_base64=binascii.a2b_base64,
    b2a_base64=binascii.b2a_base64,
)

_statvfs = os.statvfs
BLOCKS = 212
OTHER_BLOCKS = 50  # firmware and other files on the board


def statvfs(path):
    """The flash of the Pico: 212 blocks of 4 KB, every file in the test folder takes whole blocks."""
    if path != "/":
        return _statvfs(path)
    free = BLOCKS - OTHER_BLOCKS - sum(-(-e.stat().st_size // 4096) for e in os.scandir(".") if e.is_file())
    return 4096, 4096, BLOCKS, free, free, 0, 0, 0, 0, 255


os.statvfs = statvfs

os.ilistdir = lambda path=".": [(e.name, 0x8000, 0, e.stat().st_size) for e in os.scandir(path) if e.is_file()]

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

FIRMWARE = ("store", "people", "ble_decode", "ble_extra", "identity", "radio", "portal", "api", "app", "guard")


class Stdout(io.TextIOWrapper):
    """Standard output with a readable buffer, like the USB port seen from the computer."""

    def __init__(self):
        super().__init__(io.BytesIO(), encoding="utf-8", write_through=True)

    def take(self):
        text = self.buffer.getvalue().decode()
        self.buffer.seek(0)
        self.buffer.truncate()
        return text


class Stdin:
    """The other direction of the USB port. read(1) returns a whole character, as on the board."""

    def __init__(self):
        self.end, self.start = os.pipe()

    def fileno(self):
        return self.end

    def read(self, n):
        data = b""
        while True:
            data += os.read(self.end, 1)
            try:
                return data.decode()
            except UnicodeDecodeError:
                pass

    def type(self, text):
        os.write(self.start, text.encode())


def flash():
    """Work in an empty folder, which plays the flash of the Pico."""
    folder = tempfile.mkdtemp(prefix="wukong-")
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    os.chdir(folder)
    return folder


def power_on():
    """Import the firmware again from scratch, as after a restart. The files stay."""
    for name in FIRMWARE:
        sys.modules.pop(name, None)
    clock["ms"] = 1000
    import store

    store.start()
    return store
