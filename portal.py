# HTTP server and captive portal DNS. Nothing here waits: poll() does a small piece of work for every
# open connection and returns, so BLE packets are processed between the pieces.

import socket
import time
from errno import EAGAIN

from micropython import const

import store

_CLIENTS = const(5)
_IDLE_MS = const(4000)  # phones open spare connections and send nothing
_STALL_MS = const(10000)
_REQUEST = const(2048)

# Paths that phones and computers use to find out whether they are behind a captive portal.
PROBES = (
    "/generate_204", "/gen_204", "/hotspot-detect.html", "/library/test/success.html",
    "/connecttest.txt", "/ncsi.txt", "/canonical.html", "/success.txt", "/redirect",
    "/fwlink", "/mobile/status.php", "/kindle-wifi/wifistub.html", "/check_network_status.txt",
)
REASONS = {200: "OK", 204: "No Content", 302: "Found", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed"}

ip = ""
names = ()
hits = 0
last_sent = -1000  # uptime when a browser last took some data
dns_queries = 0
clients = []
_listener = None
_dns = None
_handler = None
_welcomed = set()


class Client:
    def __init__(self, sock, address):
        self.sock = sock
        self.address = address
        self.request = b""
        self.body = None  # generator with the rest of the response
        self.view = b""  # unsent part of the current piece
        self.since = time.ticks_ms()


def set_address(address, host):
    """Address and names under which the page is open. Others are redirected here."""
    global ip, names
    ip = address
    names = ("", address, host, host + ".local", "localhost")


def start(handler, captive, port=80):
    """handler(method, path, args, headers) returns (status, content type, iterable with the body)."""
    global _listener, _dns, _handler
    _handler = handler
    _listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _listener.bind(("0.0.0.0", port))
    _listener.setblocking(False)
    _listener.listen(4)
    if captive:
        _dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _dns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _dns.bind(("0.0.0.0", 53))
        _dns.setblocking(False)


def release():
    """The board has left its own network, so the names must not be answered any more."""
    global _dns
    if _dns:
        _dns.close()
        _dns = None
    _welcomed.clear()


# --- HTTP ---


def unquote(raw):
    raw = raw.replace("+", " ").encode()
    if b"%" not in raw:
        return store.to_text(raw)
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 0x25:
            try:
                out.append(int(raw[i + 1 : i + 3], 16))
                i += 3
                continue
            except ValueError:
                pass
        out.append(raw[i])
        i += 1
    return store.to_text(out)


def parse_url(url):
    """Split "/path?a=1&b=2" into the path and a dict of decoded values."""
    path, _, query = url.partition("?")
    args = {}
    for pair in query.split("&"):
        key, _, value = pair.partition("=")
        if key:
            args[key] = unquote(value)
    return path, args


def _head(status, ctype, extra=""):
    return "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nConnection: close\r\nCache-Control: no-store\r\n%s\r\n" % (
        status, REASONS.get(status, ""), ctype, extra)


def _probe_answer(path):
    """What the operating system expects from the open internet. It then keeps the network."""
    if path in ("/generate_204", "/gen_204"):
        return 204, "text/plain", ()
    if path == "/connecttest.txt":
        return 200, "text/plain", ("Microsoft Connect Test",)
    if path == "/ncsi.txt":
        return 200, "text/plain", ("Microsoft NCSI",)
    return 200, "text/html", ("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",)


def _respond(client):
    """Generator with the whole response to one request."""
    global hits
    hits += 1
    head, _, _ = client.request.partition(b"\r\n\r\n")
    client.request = b""
    rows = store.to_text(head).split("\r\n")
    parts = rows[0].split(" ")
    method = parts[0]
    path, args = parse_url(parts[1] if len(parts) > 1 else "/")
    headers = {}
    for row in rows[1:]:
        key, _, value = row.partition(":")
        headers[key.strip().lower()] = value.strip()
    host = headers.get("host", "").split(":")[0].lower()
    known = client.address in _welcomed
    if method == "POST" and host not in names:
        yield _head(403, "text/plain")
        return
    if path == "/" or path.startswith("/api/"):
        if len(_welcomed) > 32:
            _welcomed.clear()
        _welcomed.add(client.address)
    probe = path.startswith(PROBES)
    if (probe or host not in names) and not known:
        url = "http://%s/" % ip
        yield _head(302, "text/html; charset=utf-8", "Location: %s\r\n" % url)
        yield "<html><body><a href='%s'>Otevrit logger</a></body></html>" % url
        return
    if probe:
        status, ctype, body = _probe_answer(path)
    else:
        status, ctype, body = _handler(method, path, args, headers)
    yield _head(status, ctype)
    yield from body  # closing this generator closes the body and its file too


def _work(client, now):
    """Move one connection forward. Returns False when it should be closed."""
    global last_sent
    idle = time.ticks_diff(now, client.since)
    if client.body is None:
        try:
            piece = client.sock.recv(512)
        except OSError as exc:
            return exc.errno == EAGAIN and idle < _IDLE_MS
        if not piece:
            return False
        client.request += piece
        if b"\r\n\r\n" not in client.request:
            return len(client.request) < _REQUEST
        client.body = _respond(client)
        client.since = now
    for _ in range(6):
        if not client.view:
            try:
                piece = next(client.body)
            except StopIteration:
                return False
            client.view = memoryview(piece.encode() if isinstance(piece, str) else piece)
            continue
        try:
            sent = client.sock.send(client.view)
        except OSError as exc:
            return exc.errno == EAGAIN and idle < _STALL_MS
        if not sent:  # a full buffer can also be reported as 0 or None
            return idle < _STALL_MS
        client.view = client.view[sent:]
        client.since = now
        last_sent = store.up
        idle = 0
    return True


def _close(client):
    clients.remove(client)
    client.sock.close()
    if client.body:
        client.body.close()


def poll():
    now = time.ticks_ms()
    while True:
        try:
            sock, address = _listener.accept()
        except OSError:
            break
        sock.setblocking(False)
        if len(clients) >= _CLIENTS:
            # Prefer dropping a connection that has not asked for anything yet.
            waiting = [c for c in clients if c.body is None]
            _close((waiting or clients)[0])
        clients.append(Client(sock, address[0]))
    for client in list(clients):
        try:
            alive = _work(client, now)
        except Exception as exc:
            store.error("HTTP", exc)
            alive = False
        if not alive:
            _close(client)


# --- DNS ---


def dns_answer(query):
    """Every A query gets the address of the Pico, other types get an empty answer."""
    end = 12
    while end < len(query) and query[end]:
        end += query[end] + 1
    end += 5
    if len(query) < 17 or end > len(query):
        return None
    answer = b""
    if query[end - 4] == 0 and query[end - 3] == 1:
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + bytes(int(x) for x in ip.split("."))
    return query[:2] + b"\x81\x80\x00\x01\x00" + (b"\x01" if answer else b"\x00") + b"\x00\x00\x00\x00" + query[12:end] + answer


def poll_dns():
    global dns_queries
    if _dns is None:
        return
    for _ in range(4):
        try:
            query, address = _dns.recvfrom(512)
        except OSError:
            return
        dns_queries += 1
        answer = dns_answer(query)
        if answer:
            try:
                _dns.sendto(answer, address)
            except OSError:
                pass
