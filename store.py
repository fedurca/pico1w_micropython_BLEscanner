# Time, settings and files on the flash.
#
# Time is kept as (boot number, whole seconds since that boot). csv_boots.py says when each boot
# started in UTC, so records made before the clock was set get the right time later as well.
# The RTC is not used: Thonny writes local time into it.

import json
import os
import sys
import time

from micropython import const

CAPTURE = "csv_capture.py"
GROUPS = "csv_groups.py"
LABELS = "csv_labels.py"
PERSONS = "csv_persons.py"
ALERTS = "csv_alerts.py"
PRESENCE = "csv_presence.py"
DEVICES = "csv_devices.py"
BOOTS = "csv_boots.py"
CRASHES = "csv_crash.py"
CONFIG = "config.json"
HIST = "csv_hist_%04d.py"
HIST_HEADER = "boot,uptime_s,dev,n,min,avg,max,macs\n"

_HIST_SIZE = const(16384)
_TMP = "store.new"
_SPARE = const(32768)
FREE_PART = 5  # one fifth of the flash always stays free, the history may take the rest

config = {
    "wifi_ssid": "",
    "wifi_pass": "",
    "ap_ssid": "Wukong BLE",
    "ap_pass": "wukong2040",
    "pin": "",
    "irk": {},
    "scan": "active",
    "group": True,
    "sound": True,
    "leds": False,
    "syslog": "",
    "debug": False,
}

idle = None  # called while a long file is being written, app sets it to radio.drain
boot = 0
up = 0
boots = {}
last_error = ""
_ms = time.ticks_ms()
_rest = 0


# --- time ---


def tick():
    """Advance the uptime. ticks_diff() alone would overflow after 6.2 days."""
    global up, _ms, _rest
    now = time.ticks_ms()
    _rest += time.ticks_diff(now, _ms)
    _ms = now
    if _rest >= 1000:
        up += _rest // 1000
        _rest %= 1000
        return True
    return False


def utc(boot_n, up_s):
    """UTC of a moment, or 0 when the clock was not set during that boot."""
    start = boots.get(boot_n)
    return start + int(up_s) if start else 0


def set_time(now, source):
    if not 1700000000 < now < 4000000000:
        return False
    # During the start tick() does not run yet, so the time that up does not know about is added here.
    start = int(now) - up - (_rest + time.ticks_diff(time.ticks_ms(), _ms)) // 1000
    if abs(start - boots.get(boot, 0)) > 1:
        boots[boot] = start
        append(BOOTS, "boot,utc_start,source\n", ["%d,%d,%s\n" % (boot, start, source)], 4096)
    return True


def error(where, exc):
    """Remember the last error for the web. With "debug" on, the whole traceback goes to USB."""
    global last_error
    last_error = "boot %d +%d s, %s: %s %s" % (boot, up, where, type(exc).__name__, exc)
    if config["debug"]:
        print(last_error)
        sys.print_exception(exc)


# --- files ---


def to_text(raw):
    """Decode UTF-8. A broken sequence loses its bytes instead of raising."""
    try:
        return str(raw, "utf-8")
    except UnicodeError:
        return "".join(chr(b) for b in raw if b < 128)


def clean(text, size):
    """Make text from the air safe for CSV: no commas, quotes, line ends or control characters."""
    out = ""
    for ch in str(text)[:size]:
        code = ord(ch)
        if code < 32 or 126 < code < 161:
            ch = " "
        out += ";" if ch == "," else "'" if ch == '"' else ch
    return out.strip()


def size(path):
    try:
        return os.stat(path)[6]
    except OSError:
        return 0


def lines(path):
    try:
        with open(path, "rb") as f:
            for raw in f:
                yield to_text(raw).rstrip()
    except OSError:
        pass


def table(path):
    """Yield the rows of a CSV file as {column: text}. Columns are found by name, not by position."""
    names = None
    for line in lines(path):
        parts = line.split(",")
        if names is None:
            names = parts
        elif len(parts) == len(names):
            yield dict(zip(names, parts))


def replace(path, rows):
    """Write a whole file. The rename is atomic, so a crash leaves the old or the new version."""
    make_room(size(path) + _SPARE, 0)  # both versions must fit even on a flash filled by other files
    with open(_TMP, "w") as f:
        for row in rows:
            f.write(row)
            if idle:
                idle()
    if path.startswith("csv_"):
        make_room(-size(path))  # the new version is already written, the old one goes away
    os.rename(_TMP, path)


def _first(path):
    try:
        with open(path) as f:
            return f.readline()
    except (OSError, UnicodeError):
        return ""


def _newer(path, header, skip):
    yield header
    for line in lines(path):
        skip -= len(line)
        if skip < 0:
            yield line + "\n"


def append(path, header, rows, limit=0):
    """Add rows to a file. It starts again when its columns have changed. Over the limit, the older half goes."""
    if _first(path) != header:
        replace(path, [header])
    elif limit and size(path) > limit:
        replace(path, _newer(path, header, limit // 2))
    text = "".join(rows)
    make_room(len(text.encode()) + 4096)  # littlefs copies the last block when it adds to a file
    with open(path, "a") as f:
        f.write(text)


def csv_files():
    """All CSV files as sorted (name, size). History files sort from the oldest."""
    return sorted((item[0], item[3]) for item in os.ilistdir() if item[0].startswith("csv_") and item[0].endswith(".py"))


def space():
    """Free and total bytes of the flash."""
    info = os.statvfs("/")
    return info[0] * info[3], info[0] * info[2]


def make_room(extra, part=FREE_PART):
    """Delete the oldest history until a fifth of the flash is free even with the extra bytes.

    With part 0 the extra bytes only have to fit. The whole flash counts, not only the CSV files. The newest history file always stays.
    """
    block, _, total, free = os.statvfs("/")[:4]
    need = (-(-total // part) if part else 0) - (-extra // block)  # in blocks, rounded up
    if free >= need:
        return
    for name in [item[0] for item in csv_files() if item[0].startswith("csv_hist_")][:-1]:
        os.remove(name)
        if os.statvfs("/")[3] >= need:
            return


def add_history(rows):
    """Append summary rows. The data is split into small files so that only the oldest part is deleted."""
    if not rows:
        return
    number = 1
    for name, length in csv_files():
        if name.startswith("csv_hist_"):
            number = int(name[9:13])
            if length > _HIST_SIZE - sum(len(row) for row in rows):
                number += 1
    append(HIST % number, HIST_HEADER, rows)


# --- start ---


def start():
    """Load the settings, count this boot and read when the earlier ones started."""
    global boot
    try:
        with open(CONFIG) as f:
            config.update(json.load(f))
    except OSError:
        pass
    except ValueError as exc:
        error(CONFIG, exc)
    try:
        with open("boot.cnt") as f:
            boot = int(f.read())
    except (OSError, ValueError):
        pass
    boot += 1
    replace("boot.cnt", [str(boot)])
    for row in table(BOOTS):
        try:
            boots[int(row["boot"])] = int(row["utc_start"])
        except (KeyError, ValueError):
            pass
    for old in sorted(boots)[:-60]:
        del boots[old]


def save_config():
    replace(CONFIG, [json.dumps(config)])


def note_crash(boot_n, up_s, reason):
    """Remember why the program ended. Returns how many of the last crashes came within a minute."""
    rows = ["%d,%d,%s\n" % (boot_n, up_s, clean(reason, 160))]
    old = [line + "\n" for line in lines(CRASHES)][1:][-19:]
    replace(CRASHES, ["boot,uptime_s,reason\n"] + old + rows)
    quick = 0
    for line in reversed(old + rows):
        parts = line.split(",", 2)
        if int(parts[0]) != boot_n - quick or int(parts[1]) >= 60:
            break
        quick += 1
    return quick
