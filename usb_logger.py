#!/usr/bin/env python3
"""Record every BLE packet from the Pico over USB.

    python3 usb_logger.py                 run until Ctrl-C, files go to logs/
    python3 usb_logger.py --minutes 45    stop after 45 minutes

Packets go to wukong-<time>.pcap, which opens in Wireshark. The logger state goes to
wukong-<time>.jsonl once a minute. A new pair of files starts every midnight.
Works on the Mac and on a Raspberry Pi. It needs only pyserial.

The Pico reports neither the radio channel nor the CRC, so the channel is always 37 and the CRC is
calculated here.
"""

import argparse
import base64
import binascii
import json
import pathlib
import struct
import sys
import time

import serial
from serial.tools import list_ports

HERE = pathlib.Path(__file__).resolve().parent
PICO_VID = 0x2E8A
RECORD = struct.Struct("<IBBbB6s")  # ticks_ms, address type, packet type, RSSI, data length, address
TICKS_PERIOD = 1 << 30

PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 256, 256)
ACCESS_ADDRESS = 0x8E89BED6
# De-whitened, signal power valid, reference address valid, CRC checked and correct.
PHDR_FLAGS = 0x0001 | 0x0002 | 0x0010 | 0x0400 | 0x0800
# ADV_IND, ADV_DIRECT_IND, ADV_SCAN_IND, ADV_NONCONN_IND, SCAN_RSP as link layer PDU types.
PDU_TYPES = {0: 0, 1: 1, 2: 6, 3: 2, 4: 4}


def find_port():
    for port in list_ports.comports():
        if port.vid == PICO_VID:
            return port.device.replace("/dev/tty.", "/dev/cu.")
    return None


def crc24(pdu):
    """CRC of an advertising PDU in transmission order, initial value 0x555555."""
    state = 0xAAAAAA
    for byte in pdu:
        for _ in range(8):
            bit = (state ^ byte) & 1
            byte >>= 1
            state >>= 1
            if bit:
                state = (state | 0x800000) ^ 0x5A6000
    return state.to_bytes(3, "little")


def parse_raw(line):
    """Decode one ~base64 line into (ticks, addr_type, adv_type, rssi, addr, adv), or None."""
    try:
        raw = base64.b64decode(line[1:], validate=True)
        ticks, addr_type, adv_type, rssi, size, addr = RECORD.unpack_from(raw)
    except (binascii.Error, struct.error):
        return None
    adv = raw[RECORD.size :]
    if len(adv) != size:
        return None
    return ticks, addr_type, adv_type, rssi, addr, adv


def pcap_record(when, packet):
    _, addr_type, adv_type, rssi, addr, adv = packet
    body = addr[::-1] + (bytes(6) if adv_type == 1 else adv)
    pdu = bytes((PDU_TYPES.get(adv_type, 0) | (addr_type & 1) << 6, len(body))) + body
    data = struct.pack("<BbbBIHI", 0, rssi, 0, 0, ACCESS_ADDRESS, PHDR_FLAGS, ACCESS_ADDRESS) + pdu + crc24(pdu)
    return struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(data), len(data)) + data


def read_pcap(path):
    """Yield (time, addr_type, adv_type, rssi, addr, adv) from a file written by this script."""
    adv_types = {pdu: adv for adv, pdu in PDU_TYPES.items()}
    with open(path, "rb") as f:
        if f.read(24) != PCAP_HEADER:
            raise ValueError("%s neni zaznam z usb_logger.py" % path)
        while True:
            head = f.read(16)
            if len(head) < 16:
                return
            sec, usec, size, _ = struct.unpack("<IIII", head)
            data = f.read(size)
            if len(data) < size:
                return
            kind = data[14]
            yield sec + usec / 1e6, kind >> 6 & 1, adv_types[kind & 15], data[1] - 256 if data[1] > 127 else data[1], data[16:22][::-1], data[22:-3]


class Clock:
    """Maps the millisecond counter of the Pico to host time and follows the drift between them."""

    def __init__(self):
        self.last = None
        self.total = 0
        self.offset = None

    def host_time(self, ticks, now):
        if self.last is not None:
            step = (ticks - self.last + TICKS_PERIOD // 2) % TICKS_PERIOD - TICKS_PERIOD // 2
            if abs(step) > 60000:  # the Pico restarted
                self.offset = None
            self.total += step
            if self.offset is not None:
                self.offset += max(0, step) * 1e-7
        self.last = ticks
        offset = now - self.total / 1000
        # A packet can only arrive late, never early, so the smallest offset is the right one.
        self.offset = offset if self.offset is None else min(self.offset, offset)
        return self.total / 1000 + self.offset


class Output:
    def __init__(self, folder):
        self.folder = pathlib.Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.day = None
        self.pcap = self.states = None
        self.roll()

    def roll(self):
        day = time.strftime("%Y%m%d")
        if day == self.day:
            return
        self.close()
        self.day = day
        base = self.folder / time.strftime("wukong-%Y%m%d-%H%M%S")
        self.pcap = open(str(base) + ".pcap", "wb")
        self.pcap.write(PCAP_HEADER)
        self.states = open(str(base) + ".jsonl", "w", encoding="utf-8")
        print("zapisuju do %s.pcap a .jsonl" % base, flush=True)

    def close(self):
        for f in (self.pcap, self.states):
            if f:
                f.close()


def summary(state, packets):
    debug = state.get("debug", {})
    return "%s boot %s, beh %d s, %d zarizeni, %d paketu, ztraceno %s, zaznam %d, RAM %s B, chyba: %s" % (
        time.strftime("%H:%M:%S"),
        state.get("boot"),
        state.get("uptime_s", 0),
        len(state.get("rows", [])),
        state.get("ble_pkt", 0),
        state.get("ble_dropped", "?"),
        packets,
        debug.get("mem"),
        debug.get("err") or "-",
    )


def record(port, out, stop_at):
    """Read one connection until the time is up. Returns True when done, raises when USB fails."""
    ser = serial.Serial(port, 115200, timeout=0.2, write_timeout=2)
    clock = Clock()
    buf = b""
    reply = None
    packets = 0
    keep_alive = ask_state = 0
    try:
        ser.write(b"\nTIME %d\n" % time.time())
        while time.monotonic() < stop_at:
            now = time.monotonic()
            if now >= keep_alive:
                ser.write(b"RAW ON\n")
                keep_alive = now + 10
            if now >= ask_state:
                ser.write(b"STATE\n")
                ask_state = now + 60
                out.roll()
                out.pcap.flush()
            buf += ser.read(max(1, ser.in_waiting))
            *lines, buf = buf.split(b"\n")
            for line in lines:
                line = line.strip()
                if line.startswith(b"~"):
                    packet = parse_raw(line)
                    if packet:
                        out.pcap.write(pcap_record(clock.host_time(packet[0], time.time()), packet))
                        packets += 1
                elif line == b"<<<":
                    reply = []
                elif line == b">>>" and reply is not None:
                    text, reply = b"".join(reply).decode("utf-8", "replace"), None
                    if '"rows"' in text:
                        state = json.loads(text)
                        state["time"] = int(time.time())
                        out.states.write(json.dumps(state, ensure_ascii=False) + "\n")
                        out.states.flush()
                        print(summary(state, packets), flush=True)
                elif reply is not None:
                    reply.append(line)
        return True
    finally:
        try:
            ser.write(b"RAW OFF\n")
        except serial.SerialException:
            pass
        ser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", help="seriovy port, jinak se najde sam")
    parser.add_argument("--dir", default=str(HERE / "logs"), help="slozka pro zaznamy")
    parser.add_argument("--minutes", type=float, help="za jak dlouho skoncit")
    args = parser.parse_args()
    stop_at = time.monotonic() + args.minutes * 60 if args.minutes else float("inf")
    out = Output(args.dir)
    try:
        while time.monotonic() < stop_at:
            port = args.port or find_port()
            try:
                if port and record(port, out, stop_at):
                    break
            except (serial.SerialException, OSError, ValueError) as exc:
                print("%s spojeni prerusene: %s" % (time.strftime("%H:%M:%S"), exc), file=sys.stderr, flush=True)
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        out.close()


if __name__ == "__main__":
    main()
