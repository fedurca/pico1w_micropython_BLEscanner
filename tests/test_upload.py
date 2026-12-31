"""Reading of the replies from the Pico. The data come in pieces of any size."""

import unittest

import shim

shim.sys.path.insert(0, shim.ROOT)
import upload_main  # noqa: E402


class Port:
    """Serial port that returns the prepared pieces one by one."""

    def __init__(self, *pieces):
        self.pieces = list(pieces)
        self.sent = b""
        self.in_waiting = 0

    def read(self, size):
        return self.pieces.pop(0) if self.pieces else b""

    def write(self, data):
        self.sent += data


def pico(*pieces):
    out = upload_main.Pico.__new__(upload_main.Pico)
    out.ser = Port(*pieces)
    out.buf = bytearray()
    return out


class Reading(unittest.TestCase):
    REPLY = b'~AAAA\n<<<\n{"ok": 1, "utc": 5}\n>>>\n~BBBB\n'  # exactly what api.command writes

    def test_reply_in_one_piece(self):
        self.assertEqual(pico(self.REPLY).command("TIME 5", 0.2), {"ok": 1, "utc": 5})

    def test_reply_byte_by_byte(self):
        link = pico(*(self.REPLY[i : i + 1] for i in range(len(self.REPLY))))
        self.assertEqual(link.command("TIME 5", 0.2), {"ok": 1, "utc": 5})
        self.assertEqual(link.ser.sent, b"\nTIME 5\n")

    def test_two_replies_in_one_piece(self):
        link = pico(self.REPLY + self.REPLY.replace(b"5", b"6"))
        self.assertEqual([link.command("TIME", 0.2)["utc"] for _ in range(2)], [5, 6])

    def test_raw_repl(self):
        link = pico(b"OK", b"abc\r\n\x04\x04>", b"OK\x04Traceback\r\nOSError: 2\r\n\x04>")
        self.assertEqual(link.run("print(1)", 0.2), "abc\r\n")
        with self.assertRaisesRegex(RuntimeError, "OSError: 2"):
            link.run("open(1)", 0.2)

    def test_silence_ends_with_an_error(self):
        with self.assertRaisesRegex(RuntimeError, "timeout"):
            pico(b"<<<\n").command("STATE", 0.05)


if __name__ == "__main__":
    unittest.main()
