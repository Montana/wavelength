"""Rebuilds files from HTTP/1 traffic, and from HTTP/1, HTTP/2 and HTTP/3 with encryption if its keys were saved."""
import collections
import ctypes
import re
import zlib

from . import http2, quic, tls
from .streams import reassemble

LIMIT = 20_000_000  # Bytes per connection, and per file after unpacking.
START = re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]*\r\n")
ASK = re.compile(rb"([A-Z]{3,10}) (\S+) HTTP/1\.[01]\r\n")
Item = collections.namedtuple("Item", "conn host path method status kind data complete note")


def _headers(raw):
    out = {}
    for line in raw.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        out.setdefault(key.strip().lower().decode("latin-1"), value.strip().decode("latin-1"))
    return out


def _chunked(b, i):
    """(body, position after it, complete)."""
    out = bytearray()
    while True:
        end = b.find(b"\r\n", i, i + 1000)
        size = b[i:end].split(b";")[0].strip() if end >= 0 else b""
        if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size):
            return bytes(out), len(b), False
        n, i = int(size, 16), end + 2
        if n == 0:
            stop = b.find(b"\r\n", i) if b[i:i + 2] == b"\r\n" else b.find(b"\r\n\r\n", i) + 2
            return bytes(out), stop + 2 if stop >= i else len(b), True
        out += b[i:i + n]
        if i + n + 2 > len(b):
            return bytes(out), len(b), False
        i += n + 2


def _brotli(data):
    """Unpack with the library that comes with macOS."""
    try:
        unpack = ctypes.CDLL("/usr/lib/libcompression.dylib").compression_decode_buffer
    except (OSError, AttributeError):
        return data, "Compressed with br, which Wavelength can't unpack"
    unpack.restype = ctypes.c_size_t
    unpack.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    room = min(LIMIT, max(65536, len(data) * 8))
    while True:
        out = ctypes.create_string_buffer(room)
        n = unpack(out, room, data, len(data), None, 0xB02)
        if 0 < n < room or room >= LIMIT:  # Zero means damaged, but also that there was too little room.
            return (out.raw[:n], "Only the first part was unpacked" if n == room else "") if n else (data, "The compressed data is damaged")
        room = min(LIMIT, room * 4)


def _unpack(data, coding):
    """(data, note). The size is limited, since a small body can unpack to an enormous one."""
    if coding in ("", "identity"):
        return data, ""
    if coding == "br":
        return _brotli(data)
    if coding not in ("gzip", "x-gzip", "deflate"):
        return data, "Compressed with %s, which Wavelength can't unpack" % coding[:20]
    for bits in ((31,) if "gzip" in coding else (15, -15)):
        z = zlib.decompressobj(bits)
        try:
            out = z.decompress(data, LIMIT)
            return out, "Only the first part was unpacked" if z.unconsumed_tail else ""
        except zlib.error:
            pass
    return data, "The compressed data is damaged"


def _messages(b, start, no_body=lambda n, status: False):
    """[(match, headers, body, complete)] for one direction."""
    out, i = [], 0
    while len(out) < 5000:
        m = start.match(b, i)
        if not m:  # Skip data that isn't a message, such as the rest of a file cut by a gap.
            m = start.search(b, i)
            if not m:
                return out
        end = b.find(b"\r\n\r\n", m.start())
        if end < 0:
            return out
        head, i = _headers(b[m.start():end]), end + 4
        status = int(m[1]) if start is START else 0
        size = head.get("content-length", "")
        if start is START and (status < 200 or status in (204, 304) or no_body(
                sum(int(x[0][1]) >= 200 for x in out), status)):
            body, whole = b"", True
        elif "chunked" in head.get("transfer-encoding", "").lower():
            body, i, whole = _chunked(b, i)
        elif size.isascii() and size.isdecimal() and len(size) < 16:
            body = b[i:i + int(size)]
            whole, i = len(body) == int(size), i + int(size)
        elif start is START:  # The body lasts until the connection closes.
            body, whole, i = b[i:], True, len(b)
        else:
            body, whole = b"", True
        out.append((m, head, bytes(body), whole))
    return out


def _second(number, conn, sides, note):
    """[Item] from HTTP/2."""
    client = "out" if sides["out"].startswith(http2.PREFACE) else "in"
    asks = http2.messages(bytes(sides[client]), True)
    replies = http2.messages(bytes(sides["in" if client == "out" else "out"]), False)
    return _pairs(number, conn, asks, replies, note)


def _pairs(number, conn, asks, replies, note):
    """[Item] from {stream: [headers, body, complete]} for requests and replies."""
    out = []
    for stream in sorted(asks.keys() | replies.keys()):
        ask, reply = asks.get(stream, [{}, b"", True]), replies.get(stream)
        for message, status in ((ask, "sent"), (reply, reply and reply[0].get(":status", ""))):
            if message and message[1]:
                data, trouble = _unpack(bytes(message[1]), message[0].get("content-encoding", "").strip().lower())
                out.append(Item(number, ask[0].get(":authority", "") or conn.host or conn.remote, ask[0].get(":path", ""),
                                ask[0].get(":method", ""), status, message[0].get("content-type", "").split(";")[0].strip().lower()[:80],
                                data, message[2] and not trouble, trouble or ("" if message[2] else note)))
    return out


def open_quic(packets, keys, limit):
    c = packets[0].conn
    return quic.decrypt((("out" if (p.src, p.sport) == (c.local, c.lport) else "in", p.data[p.pay:p.end]) for p in packets), keys, limit)


def quic_text(packets, keys, limit=2_000_000):
    """One QUIC connection for Follow stream: ([[direction, bytes, 0]], problem, cut). Requests and replies become readable text."""
    s, out = open_quic(packets, keys, limit), []
    client, server = ("in", "out") if s.client == "in" else ("out", "in")
    for stream in sorted(s.http.messages["client"].keys() | s.http.messages["server"].keys()):
        for side, way in (("client", client), ("server", server)):
            head, body, _ = s.http.messages[side].get(stream, ({}, b"", True))
            if head:
                text = "".join("%s: %s\n" % x for x in head.items())
                out.append([way, text.encode() + b"\n" + _unpack(bytes(body), head.get("content-encoding", "").lower())[0] + b"\n\n", 0])
    out += [[server if from_server else client, bytes(b), 0] for (_, from_server), b in sorted(s.raw.items())]
    return out, s.problem, s.cut


def items(packets, keys=None):
    """[Item] for every HTTP response in these packets, and for data sent with requests.

    keys: from tls.KeyLog, to include connections that can be decrypted.
    """
    groups, out = collections.OrderedDict(), []
    for p in packets:
        if p.conn and (p.conn.app == "HTTP" and "tcp" in p.protos or keys and (
                p.conn.app == "TLS" and "tcp" in p.protos or p.conn.app == "QUIC")):
            groups.setdefault(p.conn.id, []).append(p)
    for number, pk in groups.items():
        if pk[0].conn.app == "QUIC":
            s = open_quic(pk, keys, LIMIT)
            out += _pairs(number, pk[0].conn, s.http.messages["client"], s.http.messages["server"],
                          s.problem or "This connection had not finished, or some packets were not captured")
            continue
        c, sides, gaps = pk[0].conn, {"in": bytearray(), "out": bytearray()}, {"in": [], "out": []}
        chunks, cut = reassemble(pk, (c.local, c.lport), LIMIT)
        trouble = ""
        if pk[0].conn.app == "TLS":
            chunks, trouble = tls.decrypt(chunks, keys)
        for way, data, missing in chunks:
            if 0 < missing <= 1_000_000:  # Keep lengths right, but remember that this part is blank.
                gaps[way].append(len(sides[way]))
                sides[way] += bytes(missing)
            elif missing:
                gaps[way].append(len(sides[way]))
            sides[way] += data
        if http2.PREFACE in (sides["out"][:24], sides["in"][:24]):
            out += _second(number, c, sides, trouble)
            continue
        server = "in" if START.search(sides["in"]) else "out"  # This Mac can be the server.
        asks = _messages(bytes(sides["out" if server == "in" else "in"]), ASK)
        replies = _messages(bytes(sides[server]), START,
                            lambda n, status: n < len(asks) and asks[n][0][1] in (b"HEAD", b"CONNECT"))
        finals = [r for r in replies if int(r[0][1]) >= 200]

        def add(pair, message, status, way):
            m, head, body, whole = message
            ask = pair or (None, {}, b"", True)
            data, note = _unpack(body, head.get("content-encoding", "").strip().lower())
            if gaps[way] or cut:
                whole, note = False, note or "Some packets of this connection were not captured"
            out.append(Item(number, ask[1].get("host", "") or c.host or c.remote,
                            ask[0][2].decode("latin-1") if ask[0] else "", ask[0][1].decode() if ask[0] else "",
                            status, head.get("content-type", "").split(";")[0].strip().lower()[:80], data, whole, note))

        for a in asks:
            if a[2]:
                add(a, a, "sent", "out" if server == "in" else "in")
        for n, r in enumerate(finals):
            if r[2]:
                add(asks[n] if n < len(asks) else None, r, r[0][1].decode(), server)
    return out


KINDS = {"text/html": ".html", "text/css": ".css", "text/plain": ".txt", "application/json": ".json", "image/png": ".png",
         "image/jpeg": ".jpg", "image/gif": ".gif", "image/svg+xml": ".svg", "image/webp": ".webp", "application/pdf": ".pdf",
         "text/javascript": ".js", "application/javascript": ".js", "application/xml": ".xml", "text/xml": ".xml"}


def file_name(item, taken=()):
    """A safe name for saving. The address comes from the network, so only plain characters are kept."""
    last = item.path.split("?")[0].split("#")[0].rstrip("/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", last).strip("._-")[:80] or "index"
    want = KINDS.get(item.kind, "" if "." in name else ".bin")
    if want and not name.lower().endswith((want, ".jpeg", ".htm")):
        name += want
    base, dot, tail = name.rpartition(".")
    n, out = 1, name
    while out.lower() in taken:
        n += 1
        out = "%s-%d.%s" % (base, n, tail) if dot else "%s-%d" % (name, n)
    return out
