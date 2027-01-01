# Watchdog, restart after a crash and a clean stop with Ctrl-C.
#
# A hardware timer feeds the watchdog while the main loop is alive. Ctrl-C switches the watchdog off, so
# Stop in Thonny, an upload or work in the REPL never reset the board. The scratch registers of the
# watchdog keep their content over a reset, so the clock and the reason are not lost. After a clean stop
# the hardware timer runs on, so the clock is right after Ctrl-D as well.

import io
import sys
import time

from machine import WDT, Timer, mem32, reset
from micropython import const, kbd_intr

import store

_CTRL = const(0x40058000)
_STATE = const(0x4005800C)  # scratch 0
_START = const(0x40058010)  # scratch 1: UTC when the boot started
_UPTIME = const(0x40058014)  # scratch 2: seconds since then
_BOOT = const(0x40058018)  # scratch 3
_TIMER_HIGH = const(0x40054024)  # microseconds since the reset
_TIMER_LOW = const(0x40054028)
# These fit a small int, so the interrupt can add the phase of the main loop without allocating.
_RUNNING = const(0x17550000)
_CRASHED = const(0x17560000)
_STOPPED = const(0x17570000)
_HANG_MS = const(30000)

PHASES = ("start", "BLE", "web", "USB", "DNS", "tlačítka", "sekunda", "zápis")

alive = 0
phase = 0
_seconds = 0
_wdt = None
_timer = None


def _beat(_):
    """Hard interrupt every 2 s, nothing may be allocated here."""
    global _seconds
    _seconds += 2
    mem32[_UPTIME] = _seconds
    mem32[_STATE] = _RUNNING + phase
    if time.ticks_diff(time.ticks_ms(), alive) < _HANG_MS:
        _wdt.feed()


def _on():
    global _wdt, _timer, alive, _seconds
    store.tick()  # the start took some seconds that the uptime does not know about yet
    alive = time.ticks_ms()
    _seconds = store.up
    mem32[_BOOT] = store.boot
    mem32[_START] = 0
    _wdt = WDT(timeout=8000)
    _timer = Timer(period=2000, mode=Timer.PERIODIC, callback=_beat, hard=True)


def _powered():
    """Seconds since the last hardware reset. A soft reset does not change them."""
    while True:
        high = mem32[_TIMER_HIGH]
        low = mem32[_TIMER_LOW]
        if high == mem32[_TIMER_HIGH]:  # otherwise the low half has overflowed between the reads
            return ((high << 32) + low) // 1000000


def off(state):
    if _timer:
        _timer.deinit()
    mem32[_CTRL] = mem32[_CTRL] & ~(1 << 30)
    mem32[_STATE] = state
    if state == _STOPPED:
        now = store.utc(store.boot, store.up)
        mem32[_UPTIME] = _powered()
        mem32[_START] = now - _powered() if now else 0


def keep_time():
    """Called every second, so that the next boot knows the time."""
    mem32[_START] = store.boots.get(store.boot, 0)


def _after_reset():
    """Take over the time from before the reset. Returns the number of quick crashes in a row."""
    state = mem32[_STATE]
    kind = state & 0xFFFF0000
    start = mem32[_START]
    seconds = mem32[_UPTIME]
    if kind == _STOPPED and start and _powered() >= seconds:
        store.set_time(start + _powered(), "reset")
    if kind not in (_RUNNING, _CRASHED):
        return 0
    if start:
        store.set_time(start + seconds + time.ticks_ms() // 1000, "reset")
    if kind == _CRASHED:
        return 0
    where = state & 0xFF
    return store.note_crash(mem32[_BOOT], seconds, "zaseknuti: " + (PHASES[where] if where < len(PHASES) else "?"))


def _reason(exc):
    out = io.StringIO()
    sys.print_exception(exc, out)
    lines = out.getvalue().strip().split("\n")
    return "%s | %s" % (lines[-1], lines[-2].strip() if len(lines) > 2 else "")


def run():
    store.start()
    if _after_reset() >= 3:
        print("Treti zaseknuti do minuty, zustavam v REPL. Duvod je v", store.CRASHES)
        return
    app = None
    try:
        import app

        app.start()
        _on()
        app.loop()
    except KeyboardInterrupt:
        kbd_intr(-1)  # a second Ctrl-C must not interrupt the last save
        off(_STOPPED)
        try:
            if app:
                app.stop()
        finally:
            kbd_intr(3)
        print("Zastaveno, data jsou ulozena. Spusteni: Ctrl-D")
    except Exception as exc:
        off(_CRASHED)
        sys.print_exception(exc)
        quick = store.note_crash(store.boot, store.up, _reason(exc))
        try:
            if app:
                app.stop()
        except Exception as second:
            sys.print_exception(second)
        if quick >= 3:
            print("Treti pad do minuty, zustavam v REPL. Duvod je v", store.CRASHES)
            return
        print("Restart po chybe")
        time.sleep(1)
        reset()
