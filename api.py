# Commands of the web and of USB. Both use the same table, so everything on the web works over USB too:
#
#     GET /api/state
#     POST /api/label?id=G12&text=kitchen
#
# Over USB the reply is between the lines <<< and >>>. Frequent commands have short names, see SHORT.

import gc
import json
import os
import select
import sys
import time

import identity
import people
import portal
import radio
import store

PAGE = "index.html"
SHORT = {
    "STATE": ("GET", "state", ()),
    "FILES": ("GET", "files", ()),
    "DOWNLOAD": ("GET", "download", ("file",)),
    "HISTORY": ("GET", "history", ()),
    "TIME": ("POST", "time", ("now",)),
    "LABEL": ("POST", "label", ("id", "text")),
    "PERSON": ("POST", "person", ("name",)),
    "RENAME": ("POST", "person", ("id", "name")),
    "ASSIGN": ("POST", "assign", ("person", "id")),
    "ALERT": ("POST", "alert", ("id", "on")),
    "IRK": ("POST", "irk", ("name", "key")),
    "PAIR": ("POST", "pair", ("id",)),
    "BLE": ("POST", "ble", ("on",)),
    "GROUP": ("POST", "group", ("on",)),
    "SCAN": ("POST", "scan", ("mode",)),
    "SOUND": ("POST", "sound", ("on",)),
    "FLUSH": ("POST", "flush", ()),
    "CLEAR": ("POST", "clear", ("what", "confirm")),
}
CONFIG_KEYS = ("wifi_ssid", "wifi_pass", "ap_ssid", "ap_pass", "pin", "syslog", "leds", "debug")

status = {}  # filled by app: mode, ip, ssid
save = None  # function that writes everything to the flash
saved_up = 0
_wrong_pins = 0
_locked_until = 0


# --- reading ---


def _pieces(items):
    """JSON list written item by item, so that the whole of it is never in the RAM."""
    first = True
    yield "["
    for item in items:
        yield ("" if first else ",") + json.dumps(item)
        first = False
    yield "]"


def state():
    gc.collect()
    free, total = store.space()
    used = sum(item[1] for item in store.csv_files())
    head = {
        "boot": store.boot,
        "uptime_s": store.up,
        "utc": store.utc(store.boot, store.up),
        "boots": {str(boot): store.boots[boot] for boot in identity.used_boots() if boot in store.boots},
        "ble": radio.enabled,
        "ble_pkt": radio.packets,
        "ble_dropped": radio.dropped,
        "ble_errors": radio.errors,
        "scan": store.config["scan"],
        "group": store.config["group"],
        "sound": store.config["sound"],
        "pin": bool(store.config["pin"]),
        "csv_bytes": used,
        "csv_limit": max(0, used + free - total // store.FREE_PART),
        "fs_free": free,
        "fs_total": total,
        "saved_up": saved_up,
        "irk": list(store.config["irk"]),
        "pair": {"can": radio.can_pair, "mode": radio.pair_mode, "msg": radio.pair_msg},
        "persons": [[pid, name, pid in people.alerts, people.members(pid)] for pid, name in people.persons.items()],
        "debug": {
            "scanning": radio.scanning,
            "relaxed": radio.relaxed,
            "silent_s": store.up - radio.last_up,
            "raw": bool(radio.raw_until),
            "http": portal.hits,
            "dns": portal.dns_queries,
            "clients": len(portal.clients),
            "mem": gc.mem_free(),
            "err": store.last_error,
        },
        "cols": identity.COLS,
    }
    head.update(status)
    yield json.dumps(head)[:-1] + ',"rows":'
    for piece in _pieces(identity.rows(store.config["group"])):
        yield piece
    yield "}"


def _file(name):
    with open(name, "rb") as f:
        while True:
            piece = f.read(1024)
            if not piece:
                return
            yield piece


def _history(paired_only=False):
    """All history files as one table with the time added. With paired_only, only IRK devices."""
    allowed = None
    if paired_only:
        allowed = {row["dev"] for row in store.table(store.DEVICES) if row["id"].startswith("IRK:")}
    yield "utc," + store.HIST_HEADER
    for name, _ in store.csv_files():
        if name.startswith("csv_hist_"):
            lines = store.lines(name)
            try:
                for line in lines:
                    parts = line.split(",", 3)
                    if parts[0] != "boot" and len(parts) >= 3:
                        if allowed is not None and parts[2] not in allowed:
                            continue
                        yield "%d,%s\n" % (store.utc(int(parts[0]), int(parts[1])), line)
            finally:
                lines.close()  # the download may end in the middle of the file


# --- changes ---


def _switch(args, now):
    """The new value of a switch. Without "on" it is flipped."""
    return args["on"] == "1" if "on" in args else not now


def _setting(key, value):
    store.config[key] = value
    store.save_config()
    return {key: value}


def _label(args):
    found = identity.find(args["id"])
    if not found:
        return None
    keys = [key for r in found for key in identity.idents(r)]
    ident = identity.durable(found)
    for key in keys:
        if key != ident and key in people.labels:
            people.set_label(key, "")
    people.set_label(ident, args.get("text", ""))
    identity.bind_all()
    return {"id": ident}


def _person(args):
    pid = args.get("id", "")
    if args.get("delete") == "1":
        done = people.delete_person(pid)
    elif pid:
        done = people.rename_person(pid, args["name"])
    else:
        done = pid = people.add_person(args["name"])
    identity.bind_all()
    return {"id": pid} if done else None


def _assign(args):
    pid = args.get("person", "")
    found = identity.find(args["id"])
    if not found:
        return None
    keys = [key for r in found for key in identity.idents(r)]
    ident = identity.durable(found) if pid not in ("", "-") else ""
    if not people.assign(keys, ident, "" if pid == "-" else pid):
        return None
    identity.bind_all()
    return {"id": ident}


def _alert(args):
    key = args["id"]
    if key in people.persons:
        people.set_alert(key, _switch(args, key in people.alerts))
    else:
        found = identity.find(key)
        if not found:
            return None
        keys = [item for r in found for item in identity.idents(r) if item in people.alerts]
        on = _switch(args, bool(keys))
        for item in keys:
            people.set_alert(item, False)
        key = identity.durable(found) if on else key
        if on:
            people.set_alert(key, True)
    identity.bind_all()
    return {"id": key, "on": key in people.alerts}


def _time(args):
    return {"utc": store.utc(store.boot, store.up)} if store.set_time(int(args["now"]), "client") else None


def _pair(args):
    """Start advertising for pairing, connect to a specific device, or stop pairing."""
    if args.get("stop") == "1" or args.get("id", "").upper() == "STOP":
        radio.pair_stop("párování zastaveno")
        return {"mode": radio.pair_mode}
    row_id = args.get("id", "")
    if row_id:
        found = identity.find(row_id)
        if not found:
            return None
        found.sort(key=lambda o: (o[identity._LBOOT], o[identity._LUP]), reverse=True)
        r = found[0]
        name = args.get("name") or r[identity._LABEL] or r[identity._NAME] or row_id.replace(":", "")
        radio.pair_connect(r[identity._TYPE], r[identity._ADDR], name)
        return {"mode": radio.pair_mode, "id": row_id}
    radio.pair_advertise(args.get("name", ""))
    return {"mode": radio.pair_mode}


def _irk(args):
    name = store.clean(args["name"], 24)
    if not name:
        return None
    if args.get("key"):
        key = args["key"].strip()
        people.parse_key(key)  # a wrong key ends here and nothing is saved
        store.config["irk"][name] = key
    else:
        store.config["irk"].pop(name, None)
    store.save_config()
    people.load_keys()
    identity.resolve_all()
    return {"irk": list(store.config["irk"])}


def _ble(args):
    radio.switch(_switch(args, radio.enabled))
    return {"ble": radio.enabled}


def _group(args):
    return _setting("group", _switch(args, store.config["group"]))


def _scan(args):
    if args["mode"] not in ("active", "passive"):
        return None
    out = _setting("scan", args["mode"])
    radio.restart()
    return out


def _sound(args):
    return _setting("sound", _switch(args, store.config["sound"]))


def _flush(args):
    save()
    return {"csv_bytes": sum(item[1] for item in store.csv_files())}


def _clear(args):
    """what=history deletes the history, what=devices forgets the devices. Persons and labels stay."""
    what = args["what"]
    if args.get("confirm") != "yes" or what not in ("history", "devices"):
        return None
    if what == "history":
        for name, _ in store.csv_files():
            if name.startswith("csv_hist_") or name == store.PRESENCE:
                os.remove(name)
    else:
        identity.clear()
        save()
    return {"what": what}


ACTIONS = {
    "time": _time, "label": _label, "person": _person, "assign": _assign, "alert": _alert, "irk": _irk, "pair": _pair, "ble": _ble,
    "group": _group, "scan": _scan, "sound": _sound, "flush": _flush, "clear": _clear,
}


# --- both interfaces ---


def request(method, name, args):
    """Returns (status, content type, iterable with the body)."""
    if method == "GET":
        if name == "state":
            return 200, "application/json", state()
        if name == "files":
            return 200, "application/json", _pieces(store.csv_files())
        if name == "history":
            return 200, "text/csv; charset=utf-8", _history(args.get("paired") == "1")
        if name == "download":
            wanted = args.get("file")
            if any(item[0] == wanted for item in store.csv_files()):
                return 200, "text/csv; charset=utf-8", _file(wanted)
            return _error(404, "neznamy soubor")
    if name not in ACTIONS:
        return _error(404, "neznamy prikaz")
    if method != "POST":
        return _error(405, "zmeny jen pres POST")
    if name == "pair" and not radio.can_pair:
        return _error(400, "tento firmware MicroPythonu neumi parovani")
    try:
        out = ACTIONS[name](args)
    except (KeyError, ValueError) as exc:
        return _error(400, "chybny parametr %s" % exc)
    if out is None:
        return _error(400, "nejde provest")
    out["ok"] = 1
    return 200, "application/json", (json.dumps(out),)


def _error(code, text):
    return code, "application/json", (json.dumps({"ok": 0, "err": text}),)


def _allowed(headers):
    """Another web site cannot send the header X-Wukong, so it cannot change anything here."""
    global _wrong_pins, _locked_until
    if headers.get("x-wukong") != "1":
        return "chybi hlavicka X-Wukong"
    pin = store.config["pin"]
    if not pin:
        return ""
    if store.up < _locked_until:
        return "moc pokusu, zkus to za minutu"
    if portal.unquote(headers.get("x-pin", "")) == pin:
        _wrong_pins = 0
        return ""
    _wrong_pins += 1
    if _wrong_pins >= 5:
        _wrong_pins = 0
        _locked_until = store.up + 60
    return "PIN"


def web(method, path, args, headers):
    if not path.startswith("/api/"):
        if store.size(PAGE):
            return 200, "text/html; charset=utf-8", _file(PAGE)
        return 404, "text/plain", ("chybi " + PAGE,)
    if method == "POST":
        problem = _allowed(headers)
        if problem:
            return _error(403, problem)
    return request(method, path[5:], args)


# --- USB ---

_poll = select.poll()
_poll.register(sys.stdin, select.POLLIN)
_line = ""


def poll_usb():
    global _line
    while _poll.poll(0):
        ch = sys.stdin.read(1)
        if ch in "\r\n":
            line, _line = _line, ""
            if line:
                command(line)
                return
        elif len(_line) < 300:
            _line += ch


def command(line):
    word, _, rest = line.strip().partition(" ")
    rest = rest.strip()
    word = word.upper()
    if word == "RAW":
        radio.raw(rest.upper() == "ON")
        return
    if word in ("GET", "POST"):
        path, args = portal.parse_url(rest)
        reply = request(word, path[5:] if path.startswith("/api/") else path, args)
    elif word == "CONFIG":
        reply = _config(rest)
    elif word in SHORT:
        method, name, names = SHORT[word]
        values = rest.split(" ", len(names) - 1) if rest and names else ()
        reply = request(method, name, dict(zip(names, values)))
    else:
        names = ["%s %s" % (key, " ".join("<%s>" % name for name in SHORT[key][2])) for key in sorted(SHORT)]
        reply = 200, "", _pieces(names + ["RAW ON|OFF", "CONFIG <key> <value>", "GET|POST /api/<name>?<key>=<value>"])
    write = sys.stdout.buffer.write
    write(b"<<<\n")
    try:
        for piece in reply[2]:
            started = time.ticks_ms()
            write(piece.encode() if isinstance(piece, str) else piece)
            if time.ticks_diff(time.ticks_ms(), started) > radio.USB_STUCK_MS:
                return  # the computer has the port open but does not read
    except Exception as exc:
        store.error("USB", exc)
        write(json.dumps({"ok": 0, "err": str(exc)}).encode())
    finally:
        if hasattr(reply[2], "close"):
            reply[2].close()
    write(b"\n>>>\n")


def _config(rest):
    """Passwords can be changed only over USB. The new values are used after a restart."""
    key, _, value = rest.partition(" ")
    if key not in CONFIG_KEYS:
        return _error(400, "klic: " + ", ".join(CONFIG_KEYS))
    if key == "ap_pass" and len(value) < 8:
        return _error(400, "heslo AP musi mit aspon 8 znaku")
    if isinstance(store.config[key], bool):
        value = value == "1"
    store.config[key] = value
    store.save_config()
    return 200, "", (json.dumps({"ok": 1, "key": key}),)
