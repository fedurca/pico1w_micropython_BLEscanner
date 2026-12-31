#!/usr/bin/env python3
"""Run the web of the logger on this computer, with recorded packets instead of the radio.

    python3 tests/serve.py tests/data/raw23.pcap [--port 8080] [--speed 1]

It works in a temporary folder, so nothing in the project changes.
"""

import argparse
import os
import shutil
import sys
import time as real_time

import shim

sys.path.insert(0, shim.ROOT)
import usb_logger  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pcap")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--speed", type=float, default=1)
    parser.add_argument("--copy", action="append", default=[], help="CSV file to start with")
    args = parser.parse_args()

    packets = list(usb_logger.read_pcap(args.pcap))
    copies = [os.path.abspath(path) for path in args.copy]
    print("%d packets" % len(packets), flush=True)
    folder = shim.flash()
    os.symlink(shim.ROOT + "/index.html", folder + "/index.html")  # a changed page needs only a reload
    for path in copies:
        shutil.copy(path, folder)
    store = shim.power_on()
    import api
    import app
    import identity
    import people
    import portal
    import radio

    people.load()
    identity.load()
    api.save = identity.save
    api.status = {"mode": "AP", "ip": "127.0.0.1:%d" % args.port, "ssid": "test na počítači"}
    app._beeper = app.Beeper(None)
    portal.set_address("127.0.0.1", "localhost")
    portal.start(api.web, False, args.port)
    radio.scanning = True
    begin = real_time.monotonic()
    first = packets[0][0]
    position = 0
    print("http://127.0.0.1:%d/ from %s" % (args.port, folder), flush=True)
    while True:
        passed = (real_time.monotonic() - begin) * args.speed
        shim.clock["ms"] = 1000 + int(passed * 1000)
        while position < len(packets) and packets[position][0] - first <= passed:
            _, addr_type, adv_type, rssi, addr, payload = packets[position]
            identity.touch(addr_type, addr, adv_type, rssi, payload, shim.time.ticks_ms())
            radio.packets += 1
            radio.last_up = store.up
            position += 1
        portal.poll()
        if store.tick():
            identity.tick()
            while identity.arrivals:
                app._signal(identity.arrivals.pop(0), True)
            for key in people.left():
                app._signal(key, False)
            if store.up % app.HISTORY_S == 0:
                store.add_history(identity.history())
        real_time.sleep(0.002)


if __name__ == "__main__":
    main()
