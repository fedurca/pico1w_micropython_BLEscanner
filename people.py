# Labels, persons, alerts and keys (IRK) that recognise a phone after it changes its address.
#
# Everything is bound to an ident, which outlives one address: a stable ID ("SN:...", "IP:...",
# "IRK:..."), "BLE:<address>" of a device that keeps its address, or "G<number>" of a group.

import store

AWAY_S = 300

labels = {}  # ident -> text
persons = {}  # person number -> name
owner = {}  # ident -> person number
alerts = {}  # ident or person number -> uptime when it was last heard, -1 when it is away
_keys = []  # (stable ID, AES object)
_moved = False


def load():
    # The older version of the file has no header.
    for line in store.lines(store.LABELS):
        key, _, text = line.partition(",")
        if text and key != "id":
            labels[key] = text
    for row in store.table(store.PERSONS):
        persons[row["person"]] = row["name"]
        if row["member"]:
            owner[row["member"]] = row["person"]
    for line in store.lines(store.ALERTS):
        if line != "id":
            alerts[line] = -1
    load_keys()


def _save_labels():
    store.replace(store.LABELS, ["id,label\n"] + ["%s,%s\n" % item for item in labels.items()])


def _save_persons():
    rows = ["person,name,member\n"]
    for pid, name in persons.items():
        rows += ["%s,%s,%s\n" % (pid, name, key) for key in members(pid) or [""]]
    store.replace(store.PERSONS, rows)


def _save_alerts():
    store.replace(store.ALERTS, ["id\n"] + [key + "\n" for key in alerts])


def members(pid):
    return [key for key, value in owner.items() if value == pid]


def set_label(ident, text):
    text = store.clean(text, 16)
    if text:
        labels[ident] = text
    elif ident in labels:
        del labels[ident]
    _save_labels()


def add_person(name):
    """Returns the number of the new person, or an empty string when the name is empty."""
    name = store.clean(name, 16)
    if not name:
        return ""
    pid = "P%d" % (max([0] + [int(key[1:]) for key in persons]) + 1)
    persons[pid] = name
    _save_persons()
    return pid


def rename_person(pid, name):
    name = store.clean(name, 16)
    if pid not in persons or not name:
        return False
    persons[pid] = name
    _save_persons()
    return True


def delete_person(pid):
    if pid not in persons:
        return False
    del persons[pid]
    for key in members(pid):
        del owner[key]
    _save_persons()
    if alerts.pop(pid, None) is not None:
        _save_alerts()
    return True


def assign(idents, ident, pid):
    """Give the device to a person. idents are all its known IDs, ident the one worth keeping."""
    if pid and pid not in persons:
        return False
    for key in idents:
        owner.pop(key, None)
    if pid:
        owner[ident] = pid
    _save_persons()
    return True


def set_alert(key, on):
    if on:
        alerts[key] = -1
    else:
        alerts.pop(key, None)
    _save_alerts()


def move(old, new):
    """Two groups turned out to be one device. The label, person and alert follow it."""
    global _moved
    for table in (labels, owner, alerts):
        if old in table:
            table.setdefault(new, table.pop(old))
            _moved = True


def settle():
    """Write what move() has changed. A packet can come in the middle of another write, so it only waits."""
    global _moved
    if _moved:
        _moved = False
        _save_labels()
        _save_persons()
        _save_alerts()


def heard(key):
    """Returns True when the watched device or person has just arrived."""
    last = alerts.get(key)
    if last is None:
        return False  # the watching is just being switched off
    alerts[key] = store.up
    return last < 0


def left():
    """Returns the watched keys that have just been silent for five minutes."""
    out = [key for key, last in alerts.items() if last >= 0 and store.up - last >= AWAY_S]
    for key in out:
        alerts[key] = -1
    return out


# --- identity resolving keys ---


def parse_key(text):
    """The 16 bytes of a key written as hex or base64. Raises ValueError for anything else."""
    from ubinascii import a2b_base64, unhexlify

    text = text.strip()
    key = unhexlify(text) if len(text) == 32 else a2b_base64(text)
    if len(key) != 16:
        raise ValueError("IRK")
    return key


def load_keys():
    _keys.clear()
    if not store.config["irk"]:
        return
    from cryptolib import aes

    for name, text in store.config["irk"].items():
        try:
            key = parse_key(text)
            # Keychain and other sources differ in the byte order, so both are tried.
            for raw in (key, bytes(reversed(key))):
                _keys.append(("IRK:" + name, aes(raw, 1)))
        except ValueError as exc:
            store.error("IRK " + name, exc)


def resolve(addr):
    """Stable ID of the device that made this resolvable address, or an empty string."""
    for name, cipher in _keys:
        if cipher.encrypt(bytes(13) + addr[:3])[13:] == addr[3:]:
            return name
    return ""
