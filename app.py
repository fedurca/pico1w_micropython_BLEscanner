# Wi-Fi, buttons, buzzer, alerts and the main loop.

import gc
import socket
import sys
import time

import network
from machine import PWM, Pin
from neopixel import NeoPixel

import api
import guard
import identity
import people
import portal
import radio
import store

HOST = "wukong"
SAVE_S = 600
HISTORY_S = 900
HOME_S = 60  # how often the own network looks for the home one
HOME_WAIT_S = 20
PRESENCE_HEADER = "boot,uptime_s,event,id,name\n"

_net = None
_is_ap = False
_home = None  # home network being joined while the own one still runs
_home_until = 0
_next_home = HOME_S
_next_save = SAVE_S
_next_history = HISTORY_S
_failures = 0
_beeper = None
_buttons = ()
_pixels = None
_lit = False
_loaded = False


class Button:
    """Reports how long the button was held, once it is released. Bounces under 50 ms are ignored.

    With the Wukong power switch off, both buttons read 0 all the time. So a level that is low from the
    start, low on both buttons at once or low for more than 10 s is not a press.
    """

    def __init__(self, pin, other):
        self.pin = pin
        self.other = other
        self.raw = self.level = pin.value()
        self.changed = self.down = time.ticks_ms()
        self.valid = False

    def held(self):
        value = self.pin.value()
        now = time.ticks_ms()
        if value == 0 and self.other.value() == 0:
            self.valid = False
        if value != self.raw:
            self.raw = value
            self.changed = now
        elif value != self.level and time.ticks_diff(now, self.changed) >= 50:
            self.level = value
            if value == 0:
                self.down = now
                self.valid = self.other.value() == 1
            else:
                length = time.ticks_diff(now, self.down)
                return length if self.valid and length < 10000 else 0
        return 0


class Beeper:
    """Plays tones without waiting for them."""

    def __init__(self, pin):
        self.pwm = PWM(pin)
        self.pwm.duty_u16(0)
        self.queue = []
        self.since = 0
        self.length = 0

    def play(self, *tones):
        if store.config["sound"]:
            self.queue.extend(tones)

    def poll(self):
        now = time.ticks_ms()
        if self.length and time.ticks_diff(now, self.since) < self.length:
            return
        if self.queue:
            tone, self.length = self.queue.pop(0)
            self.since = now
            if tone:
                self.pwm.freq(tone)
            self.pwm.duty_u16(20000 if tone else 0)
        elif self.length:
            self.off()

    def off(self):
        self.length = 0
        self.queue.clear()
        self.pwm.duty_u16(0)


# --- start and stop ---


def _wifi():
    """Join the home network when it is in range, otherwise start an own one."""
    global _net, _is_ap
    config = store.config
    network.hostname(HOST)
    sta = network.WLAN(network.STA_IF)
    sta.active(True)
    name = config["wifi_ssid"]
    if name:
        try:
            near = any(item[0] == name.encode() for item in sta.scan())
        except OSError:
            near = False
        if near:
            sta.connect(name, config["wifi_pass"])
            for _ in range(72):
                if sta.isconnected():
                    _net = sta
                    return
                time.sleep_ms(250)
    sta.active(False)
    _is_ap = True
    _net = network.WLAN(network.AP_IF)
    _net.active(False)
    _net.active(True)
    _net.config(essid=config["ap_ssid"], password=config["ap_pass"])
    time.sleep_ms(500)
    _net.ifconfig(("192.168.4.1", "255.255.255.0", "192.168.4.1", "192.168.4.1"))


def _go_home(up):
    """Return from the own network to the home one when it is in range and nobody uses the own one.

    connect() does not wait, so the scan goes on. Without the home network it only fails.
    """
    global _net, _is_ap, _home, _home_until, _next_home
    name = store.config["wifi_ssid"]
    if _home is None:
        if name and up >= _next_home and not _net.status("stations"):
            _home = network.WLAN(network.STA_IF)
            _home_until = up + HOME_WAIT_S
            _home.active(True)
            _home.connect(name, store.config["wifi_pass"])
        return
    if _net.status("stations") or (up >= _home_until and not _home.isconnected()):
        _home.disconnect()
        _home = None
        _next_home = up + HOME_S
    elif _home.isconnected():
        _net.active(False)
        _net, _home, _is_ap = _home, None, False
        api.status = {"mode": "STA", "ssid": name}
        portal.release()
        _set_address()
        _ntp()


def _set_address():
    """The home router may give another address after the connection was lost."""
    _net.config(pm=0xA11140)  # no power saving, with it the board misses most requests during the BLE scan
    api.status["ip"] = _net.ifconfig()[0]
    portal.set_address(api.status["ip"], HOST)


def _banner():
    config = store.config
    print("\nBLE logger, boot %d" % store.boot)
    if _is_ap:
        import qr_console

        print("WIFI SSID: %s\nWIFI HESLO: %s" % (config["ap_ssid"], config["ap_pass"]))
        matrix = qr_console.make_matrix(qr_console.wifi_payload(config["ap_ssid"], config["ap_pass"]))[0]
        for line in qr_console.render_utf8(matrix):
            print(line)
        del sys.modules["qr_console"]
    else:
        print("WIFI SSID: %s" % config["wifi_ssid"])
    print("URL: http://%s nebo http://%s.local\nPrikazy pres USB: HELP" % (portal.ip, HOST))


def start():
    global _beeper, _buttons, _pixels, _loaded
    gc.threshold(24576)
    _pixels = NeoPixel(Pin(22), 2)
    _light((0, 0, 0))
    _beeper = Beeper(Pin(9))
    a = Pin(18, Pin.IN, Pin.PULL_UP)
    b = Pin(19, Pin.IN, Pin.PULL_UP)
    _buttons = (Button(a, b), Button(b, a))
    people.load()
    identity.load()
    _loaded = True
    _wifi()
    api.status = {"mode": "AP" if _is_ap else "STA", "ssid": store.config["ap_ssid" if _is_ap else "wifi_ssid"]}
    _set_address()
    api.save = save
    store.idle = radio.drain
    portal.start(api.web, _is_ap)
    if not _is_ap:
        _ntp()
    _banner()
    radio.start()


def save():
    guard.phase = 7
    identity.save()
    api.saved_up = store.up


def stop():
    """Leave the board quiet and lose nothing. Called after Ctrl-C and after a crash."""
    radio.stop()
    if _beeper:
        _beeper.off()
    if _loaded:  # otherwise a half read table would replace the good one
        store.add_history(identity.history())
        save()


# --- things done now and then ---


def _light(color):
    global _lit
    _pixels.fill(color)
    _pixels.write()
    _lit = any(color)


def _ntp():
    import ntptime

    ntptime.host = "ntp.nic.cz"
    try:
        store.set_time(ntptime.time(), "ntp")
    except OSError:
        pass


def _signal(key, here):
    """A watched device or person has come or gone."""
    name = people.persons.get(key) or people.labels.get(key) or key
    # Right after the start nobody knows how long the device has been here.
    known = store.up > people.AWAY_S
    event = ("prichod" if known else "start") if here else "odchod"
    store.append(store.PRESENCE, PRESENCE_HEADER, ["%d,%d,%s,%s,%s\n" % (store.boot, store.up, event, key, name)], 12288)
    if not known:
        return
    _beeper.play(*(((1800, 90), (0, 50), (2500, 160)) if here else ((1800, 90), (0, 50), (1200, 200))))
    if store.config["leds"]:
        _light((0, 40, 0) if here else (40, 0, 0))
    if store.config["syslog"]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(("<134>%s: %s %s" % (HOST, event, name)).encode(), (store.config["syslog"], 514))
        except OSError as exc:
            store.error("syslog", exc)
        finally:
            sock.close()


def _second():
    global _next_save, _next_history, _failures
    up = store.up
    _failures = max(0, _failures - 1)
    guard.keep_time()
    identity.tick()
    radio.tick()
    while identity.arrivals:
        _signal(identity.arrivals.pop(0), True)
    for key in people.left():
        _signal(key, False)
    if _lit and up % 2:
        _light((0, 0, 0))
    if up % 5 == 0:
        radio.relax(bool(_net.status("stations")) if _is_ap else up - portal.last_sent < 10)
    if _is_ap:
        _go_home(up)
    else:
        if up % 60 == 0:
            if _net.isconnected():
                _set_address()
            else:
                _net.connect(store.config["wifi_ssid"], store.config["wifi_pass"])
        if up % 43200 == 0:
            _ntp()
    if up >= _next_history:
        _next_history = up + HISTORY_S
        guard.phase = 7
        store.add_history(identity.history())
    if up >= _next_save:
        _next_save = up + SAVE_S
        save()


def _press():
    if _buttons[0].held():
        radio.switch(not radio.enabled)
    held = _buttons[1].held()
    if held >= 1500:
        save()
        _beeper.play((2000, 60), (0, 40), (2000, 60))
    elif held:
        store.config["sound"] = not store.config["sound"]
        store.save_config()
        _beeper.play((2200, 80))


def loop():
    """Every step is short, so the packets never wait for long. A failed step does not stop the others."""
    global _failures
    while True:
        guard.alive = time.ticks_ms()
        try:
            guard.phase = 1
            radio.drain()
            guard.phase = 2
            portal.poll()
            guard.phase = 3
            api.poll_usb()
            guard.phase = 4
            portal.poll_dns()
            guard.phase = 5
            _press()
            _beeper.poll()
            guard.phase = 6
            if store.tick():
                _second()
        except Exception as exc:
            gc.collect()
            store.error(guard.PHASES[guard.phase], exc)
            _failures += 1
            if _failures > 100:
                raise
            time.sleep_ms(50)
        time.sleep_ms(2)
