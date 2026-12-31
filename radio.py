# BLE scan. The interrupt puts packets into a ring buffer, the main loop takes them out, gives them to
# identity and, after RAW ON, also writes them to USB for usb_logger.py.

import sys
import time
from struct import pack_into, unpack_from
from ubinascii import b2a_base64

import bluetooth
from micropython import const

import identity
import store

_SLOT = const(45)
_HEAD = const(14)
_LAST = const(63)  # number of slots - 1, it must be a power of two - 1
_IRQ_SCAN_RESULT = const(5)
_IRQ_SCAN_DONE = const(6)
_RAW_S = const(30)
_SILENT_S = const(120)

enabled = True
scanning = False
relaxed = False  # a Wi-Fi client is connected, leave more time for it
packets = 0
dropped = 0
errors = 0
last_up = 0
raw_until = 0
USB_STUCK_MS = 400  # a write waits up to 500 ms when the computer does not read

_ble = bluetooth.BLE()
_ring = bytearray(_SLOT * (_LAST + 1))
_view = memoryview(_ring)
_put = 0
_take = 0


def _irq(event, data):
    global _put, dropped, scanning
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


def start():
    global scanning, last_up
    if not _ble.active():
        _ble.active(True)
        _ble.irq(_irq)
    _ble.gap_scan(0, 80000 if relaxed else 40000, 30000, store.config["scan"] != "passive")
    scanning = True
    last_up = store.up


def stop():
    global scanning
    if _ble.active():
        _ble.gap_scan(None)
    scanning = False


def restart():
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


def drain(limit=16):
    """Process waiting packets. A bad packet is counted and never stops the program."""
    global _take, packets, errors, last_up, raw_until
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
    """Once a second: start the scan again when it has stopped or gone silent."""
    if not enabled:
        return
    if scanning and store.up - last_up > _SILENT_S:
        _ble.active(False)
    if not scanning or not _ble.active():
        start()
