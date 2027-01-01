# BLE scan and PIN-less pairing. The interrupt puts packets into a ring buffer, the main loop takes
# them out, gives them to identity and, after RAW ON, also writes them to USB for usb_logger.py.
#
# Pairing uses Just Works (no PIN). Because BTstack on the Pico W does not call _IRQ_SET_SECRET, the
# peer's IRK is read from BTstack's le_devices table in SRAM and verified against the peer's address.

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
_RAW_S = const(30)
_SILENT_S = const(120)
_PAIR_ADV_S = const(120)
_PAIR_CONN_S = const(15)

# RP2040 SRAM and layout of BTstack's le_device_memory_db_t (56 bytes, 4-byte aligned):
#   0: int addr_type (4), 4: addr (6), 10: irk (16), 26: ltk (16), 42: ediv (2), 44: rand (8),
#   52: key_size (1), 53: authenticated (1), 54: authorized (1), 55: secure_connection (1)
_SRAM_BASE = const(0x20000000)
_SRAM_SIZE = const(0x42000)
_DB_TAIL = const(52)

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
_paired = None  # (addr_type, addr_bytes, key_size, authenticated) waiting to be processed in drain()
_need_pair = None  # conn_handle to call gap_pair() on from the main loop
_services_ready = False

_ble = bluetooth.BLE()
can_pair = hasattr(_ble, "gap_pair")  # the official Pico W build of MicroPython 1.29 has no pairing
_ring = bytearray(_SLOT * (_LAST + 1))
_view = memoryview(_ring)
_put = 0
_take = 0


def _irq(event, data):
    global _put, dropped, scanning, _conn, _paired, _need_pair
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
        _need_pair = handle
    elif event in (_IRQ_CENTRAL_DISCONNECT, _IRQ_PERIPHERAL_DISCONNECT):
        _conn = None
        _need_pair = None
    elif event == _IRQ_ENCRYPTION_UPDATE:
        handle, encrypted, authenticated, bonded, key_size = data
        if encrypted and bonded and _conn and _conn[0] == handle:
            _paired = (_conn[1], _conn[2], key_size, 1 if authenticated else 0)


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
    _ble.gap_scan(0, 80000 if relaxed else 40000, 30000, store.config["scan"] != "passive")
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


# --- pairing and IRK extraction from BTstack RAM ---


def _resolves(irk, addr):
    from cryptolib import aes

    for key in (irk, bytes(reversed(irk))):
        if aes(key, 1).encrypt(bytes(13) + addr[:3])[13:] == addr[3:]:
            return True
    return False


def find_irk(ram, addr_type, addr, key_size, auth):
    """Locate the peer's 16-byte IRK in BTstack's le_devices table in SRAM.

    When the peer connected with a resolvable private address, the candidate IRK is cryptographically
    verified against that address. Otherwise the stored identity address must match.
    """
    if addr == bytes(6):
        return None  # it would match empty memory
    rpa = addr_type == 1 and addr[0] >> 6 == 1
    needle = bytes((key_size, auth))
    zero = bytes(16)
    pos = _DB_TAIL
    end = len(ram) - 4
    while pos <= end:
        pos = ram.find(needle, pos)
        if pos < 0:
            return None
        base = pos - _DB_TAIL
        pos += 1
        if base < 0 or base & 3:
            continue
        if ram[base + 54] > 1 or ram[base + 55] > 1:
            continue
        if ram[base + 1] or ram[base + 2] or ram[base + 3] or ram[base] > 1:
            continue
        irk = bytes(ram[base + 10 : base + 26])
        if irk == zero:
            continue
        if rpa:
            if _resolves(irk, addr):
                return irk
        elif ram[base] == addr_type and bytes(ram[base + 4 : base + 10]) == addr:
            return irk
    return None


def _sram():
    import uctypes

    return uctypes.bytearray_at(_SRAM_BASE, _SRAM_SIZE)


def pair_advertise(name=""):
    """Start connectable advertising for 2 minutes so any nearby phone can pair without a PIN."""
    global pair_mode, pair_until, pair_target, pair_msg
    _setup_ble()
    label = b"Wukong BLE"
    adv = b"\x02\x01\x06\x03\x03\x12\x18" + bytes((len(label) + 1, 0x09)) + label
    _ble.gap_advertise(100000, adv_data=adv, connectable=True)
    pair_mode = "adv"
    pair_until = store.up + _PAIR_ADV_S
    pair_target = store.clean(name, 24)
    pair_msg = "čekám na spárování"


def pair_connect(addr_type, addr, name=""):
    """Connect to a specific device and trigger PIN-less pairing to obtain its IRK."""
    global pair_mode, pair_until, pair_target, pair_msg
    _setup_ble()
    stop()
    _ble.gap_advertise(None)
    _ble.gap_connect(addr_type, addr, _PAIR_CONN_S * 1000)
    pair_mode = "connect"
    pair_until = store.up + _PAIR_CONN_S
    pair_target = store.clean(name, 24)
    pair_msg = "připojuju se ke " + identity.mac(addr)


def pair_stop(message=""):
    """End advertising or an active pairing connection and resume scanning."""
    global pair_mode, pair_until, pair_msg, _conn, _need_pair
    if _ble.active():
        try:
            _ble.gap_advertise(None)
        except OSError:
            pass
        if pair_mode == "connect" and not _conn:
            try:
                _ble.gap_connect(None)
            except OSError:
                pass
        if _conn:
            try:
                _ble.gap_disconnect(_conn[0])
            except OSError:
                pass
    _conn = None
    _need_pair = None
    pair_mode = "off"
    pair_until = 0
    if message:
        pair_msg = message
    if enabled and not scanning:
        start()


def _finish_pair():
    global _paired, pair_msg
    addr_type, addr, key_size, auth = _paired
    _paired = None
    try:
        irk = find_irk(_sram(), addr_type, addr, key_size, auth)
    except Exception as exc:
        store.error("IRK RAM", exc)
        irk = None
    if not irk:
        pair_stop("spárováno, ale IRK se nepodařilo přečíst z RAM")
        return
    key_hex = hexlify(irk).decode()
    name = pair_target
    if not name:
        n = 1
        while "Pair-%d" % n in store.config["irk"]:
            n += 1
        name = "Pair-%d" % n
    store.config["irk"][name] = key_hex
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
