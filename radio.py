# BLE scan and PIN-less pairing. The interrupt puts packets into a ring buffer, the main loop takes
# them out, gives them to identity and, after RAW ON, also writes them to USB for usb_logger.py.
#
# Pairing uses Just Works (no PIN). It needs the MicroPython build from the folder firmware, which hands
# over the IRK of the other device in _IRQ_SET_SECRET. The official build has no gap_pair().

import sys
import time
from struct import pack_into, unpack_from
from ubinascii import b2a_base64, hexlify

import bluetooth
from micropython import const

import identity
import people
import store

_SLOT = const(45)
_HEAD = const(14)
_LAST = const(63)  # number of slots - 1, it must be a power of two - 1
_IRQ_CENTRAL_CONNECT = const(1)
_IRQ_CENTRAL_DISCONNECT = const(2)
_IRQ_SCAN_RESULT = const(5)
_IRQ_SCAN_DONE = const(6)
_IRQ_PERIPHERAL_CONNECT = const(7)
_IRQ_PERIPHERAL_DISCONNECT = const(8)
_IRQ_ENCRYPTION_UPDATE = const(28)
_IRQ_SET_SECRET = const(30)
_SECRET_PEER_IRK = const(11)
_RAW_S = const(30)
_SILENT_S = const(120)
_PAIR_ADV_S = const(120)
_PAIR_CONN_S = const(15)

enabled = True
scanning = False
relaxed = False  # a Wi-Fi client is connected, leave more time for it
packets = 0
dropped = 0
errors = 0
last_up = 0
raw_until = 0
USB_STUCK_MS = 400  # a write waits up to 500 ms when the computer does not read

# Pairing state: mode is "off", "adv" (advertising for any device) or "connect" (to a specific device).
pair_mode = "off"
pair_until = 0
pair_target = ""  # suggested IRK name for the device being paired
pair_msg = ""
_conn = None  # (conn_handle, addr_type, addr_bytes)
_secret = None  # (address type, identity address, IRK) of the device that has just been paired
_paired = None  # (success, addr_type, addr_bytes) waiting to be processed in drain()
_need_pair = None  # conn_handle to call gap_pair() on from the main loop
_services_ready = False

_ble = bluetooth.BLE()
can_pair = hasattr(_ble, "gap_pair")  # the official Pico W build of MicroPython 1.29 has no pairing
_ring = bytearray(_SLOT * (_LAST + 1))
_view = memoryview(_ring)
_put = 0
_take = 0


def _irq(event, data):
    global _put, dropped, scanning, _conn, _paired, _need_pair, _secret
    if event == _IRQ_SCAN_RESULT:
        after = (_put + 1) & _LAST
        if after == _take:
            dropped += 1
            return
        addr_type, addr, adv_type, rssi, adv = data
        pack_into("<IBBbB6s31s", _ring, _put * _SLOT, time.ticks_ms(), addr_type, adv_type, rssi, len(adv), addr, adv)
        _put = after
    elif event == _IRQ_SCAN_DONE:
        scanning = False
    elif event in (_IRQ_CENTRAL_CONNECT, _IRQ_PERIPHERAL_CONNECT):
        handle, addr_type, addr = data
        _conn = (handle, addr_type, bytes(addr))
        _secret = None
        _need_pair = handle
    elif event in (_IRQ_CENTRAL_DISCONNECT, _IRQ_PERIPHERAL_DISCONNECT):
        _conn = None
        _need_pair = None
    elif event == _IRQ_ENCRYPTION_UPDATE:
        handle, encrypted, authenticated, bonded, key_size = data
        # Encryption starts before the keys are exchanged, that event comes without the bond and means nothing yet.
        if (bonded or not encrypted) and _conn and _conn[0] == handle:
            _paired = (bool(encrypted), _conn[1], _conn[2])
    elif event == _IRQ_SET_SECRET:
        kind, key, value = data
        if kind == _SECRET_PEER_IRK and value:
            key = bytes(key)
            _secret = (key[0], key[1:7], bytes(value))
        return True


def _setup_ble():
    global _services_ready
    if not _ble.active():
        _ble.active(True)
        _ble.irq(_irq)
        if can_pair:
            for key, value in (("bond", True), ("mitm", False), ("le_secure", True), ("io", 3)):
                try:
                    _ble.config(**{key: value})
                except (OSError, ValueError) as exc:
                    store.error("BLE " + key, exc)
        _services_ready = False
    if can_pair and not _services_ready:
        try:
            svc = (
                bluetooth.UUID(0x1812),
                ((bluetooth.UUID(0x2A4A), 0x0002 | 0x0200),),  # READ | READ_ENCRYPTED
            )
            _ble.gatts_register_services((svc,))
            _services_ready = True
        except (OSError, ValueError, AttributeError):
            pass


def start():
    global scanning, last_up
    _setup_ble()
    # The advertising needs the radio too, so the scan listens only a fifth of the time then.
    interval = 150000 if pair_mode == "adv" else 80000 if relaxed else 40000
    _ble.gap_scan(0, interval, 30000, store.config["scan"] != "passive")
    scanning = True
    last_up = store.up


def stop():
    global scanning
    if _ble.active():
        _ble.gap_scan(None)
    scanning = False


def restart():
    if pair_mode == "connect":
        return  # pair_stop() starts the scan again
    stop()
    if enabled:
        start()


def switch(on):
    global enabled
    enabled = on
    if on:
        start()
    else:
        stop()


def relax(on):
    """Change the scan window when the first Wi-Fi client connects or the last one leaves."""
    global relaxed
    if on != relaxed:
        relaxed = on
        restart()


def raw(on):
    global raw_until
    raw_until = store.up + _RAW_S if on else 0


def queued():
    return (_put - _take) & _LAST


# --- pairing ---


def _resolves(irk, addr):
    from cryptolib import aes

    for key in (irk, bytes(reversed(irk))):
        if aes(key, 1).encrypt(bytes(13) + addr[:3])[13:] == addr[3:]:
            return True
    return False


def pair_advertise(name=""):
    """Start connectable advertising for 2 minutes so any nearby phone can pair without a PIN."""
    global pair_mode, pair_until, pair_target, pair_msg
    pair_stop()
    _setup_ble()
    label = b"Wukong BLE"
    adv = b"\x02\x01\x06\x03\x03\x12\x18\x03\x19\xc1\x03" + bytes((len(label) + 1, 0x09)) + label
    _ble.gap_advertise(100000, adv_data=adv, connectable=True)
    pair_mode = "adv"
    pair_until = store.up + _PAIR_ADV_S
    pair_target = store.clean(name, 24)
    pair_msg = "čekám na spárování"
    restart()


def pair_connect(addr_type, addr, name=""):
    """Connect to a specific device and trigger PIN-less pairing to obtain its IRK."""
    global pair_mode, pair_until, pair_target, pair_msg
    if pair_mode == "connect":
        return  # one attempt at a time, a second one would only fail
    pair_stop()
    _setup_ble()
    stop()
    _ble.gap_connect(addr_type, addr, _PAIR_CONN_S * 1000)
    pair_mode = "connect"
    pair_until = store.up + _PAIR_CONN_S
    pair_target = store.clean(name, 24)
    pair_msg = "připojuji se k " + identity.mac(addr)


def pair_stop(message=""):
    """End advertising or an active pairing connection and resume scanning."""
    global pair_mode, pair_until, pair_msg, _conn, _need_pair
    if _ble.active():
        try:
            _ble.gap_advertise(None)
        except OSError:
            pass
        if pair_mode == "connect":
            try:
                _ble.gap_connect(None)  # does nothing when the connection already exists
            except OSError:
                pass
        if _conn:
            try:
                _ble.gap_disconnect(_conn[0])
            except OSError:
                pass
    _conn = None
    _need_pair = None
    slow = pair_mode == "adv"
    pair_mode = "off"
    pair_until = 0
    if message:
        pair_msg = message
    if enabled and (slow or not scanning):
        restart()


def _finish_pair():
    global _paired, _secret
    done, addr_type, addr = _paired
    secret = _secret
    _paired = _secret = None
    if not done:
        pair_stop("druhé zařízení párování nedokončilo")
        return
    if not secret or secret[2] == bytes(16):
        pair_stop("spárováno, ale zařízení nemá IRK, adresu tedy nemění")
        return
    irk = secret[2]
    if addr_type == 1 and addr[0] >> 6 == 1 and not _resolves(irk, addr):
        pair_stop("přijatý IRK nesedí k adrese zařízení, neuložen")
        return
    key_hex = hexlify(irk).decode()
    keys = store.config["irk"]
    name = pair_target
    for known in keys:
        if keys[known] == key_hex:
            name = known  # paired again
    n = 1
    while not name or keys.get(name, key_hex) != key_hex:
        name = "Pair-%d" % n
        n += 1
    keys[name] = key_hex
    store.save_config()
    people.load_keys()
    identity.resolve_all()
    pair_stop("uložen IRK pro " + name)


def drain(limit=16):
    """Process waiting packets and pairing events. A bad packet never stops the program."""
    global _take, packets, errors, last_up, raw_until, _need_pair
    if _need_pair is not None:
        handle, _need_pair = _need_pair, None
        try:
            _ble.gap_pair(handle)
        except (OSError, AttributeError) as exc:
            store.error("gap_pair", exc)
    if _paired is not None:
        _finish_pair()
    for _ in range(limit):
        if _take == _put:
            return
        base = _take * _SLOT
        ticks, addr_type, adv_type, rssi, size, addr = unpack_from("<IBBbB6s", _ring, base)
        end = base + _HEAD + min(size, 31)
        payload = bytes(_view[base + _HEAD : end])
        line = b2a_base64(_view[base:end]) if raw_until else None
        _take = (_take + 1) & _LAST
        packets += 1
        last_up = store.up
        if line:
            started = time.ticks_ms()
            sys.stdout.buffer.write(b"~" + line)
            if store.up >= raw_until or time.ticks_diff(time.ticks_ms(), started) > USB_STUCK_MS:
                raw_until = 0
        try:
            identity.touch(addr_type, addr, adv_type, rssi, payload, ticks)
        except Exception as exc:
            errors += 1
            store.error("paket " + payload.hex(), exc)


def tick():
    """Once a second: end timed-out pairing and restart the scan when it has stopped or gone silent."""
    if pair_mode != "off" and store.up >= pair_until:
        pair_stop("párování vypršelo")
    if not enabled or pair_mode == "connect":
        return
    if scanning and store.up - last_up > _SILENT_S:
        _ble.active(False)
    if not scanning or not _ble.active():
        start()
