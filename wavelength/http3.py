"""Reads HTTP/3 messages (RFC 9114) and their compressed headers (RFC 9204)."""
from .http2 import Hpack, first_values, unhuffman

MAX_TABLE = 20_000  # Entries.
MAX_FRAME = 1_000_000
# The table of the standard, in its order.
STATIC = [tuple(x.split("\t")) for x in """\
:authority	
:path	/
age	0
content-disposition	
content-length	0
cookie	
date	
etag	
if-modified-since	
if-none-match	
last-modified	
link	
location	
referer	
set-cookie	
:method	CONNECT
:method	DELETE
:method	GET
:method	HEAD
:method	OPTIONS
:method	POST
:method	PUT
:scheme	http
:scheme	https
:status	103
:status	200
:status	304
:status	404
:status	503
accept	*/*
accept	application/dns-message
accept-encoding	gzip, deflate, br
accept-ranges	bytes
access-control-allow-headers	cache-control
access-control-allow-headers	content-type
access-control-allow-origin	*
cache-control	max-age=0
cache-control	max-age=2592000
cache-control	max-age=604800
cache-control	no-cache
cache-control	no-store
cache-control	public, max-age=31536000
content-encoding	br
content-encoding	gzip
content-type	application/dns-message
content-type	application/javascript
content-type	application/json
content-type	application/x-www-form-urlencoded
content-type	image/gif
content-type	image/jpeg
content-type	image/png
content-type	text/css
content-type	text/html; charset=utf-8
content-type	text/plain
content-type	text/plain;charset=utf-8
range	bytes=0-
strict-transport-security	max-age=31536000
strict-transport-security	max-age=31536000; includesubdomains
strict-transport-security	max-age=31536000; includesubdomains; preload
vary	accept-encoding
vary	origin
x-content-type-options	nosniff
x-xss-protection	1; mode=block
:status	100
:status	204
:status	206
:status	302
:status	400
:status	403
:status	421
:status	425
:status	500
accept-language	
access-control-allow-credentials	FALSE
access-control-allow-credentials	TRUE
access-control-allow-headers	*
access-control-allow-methods	get
access-control-allow-methods	get, post, options
access-control-allow-methods	options
access-control-expose-headers	content-length
access-control-request-headers	content-type
access-control-request-method	get
access-control-request-method	post
alt-svc	clear
authorization	
content-security-policy	script-src 'none'; object-src 'none'; base-uri 'none'
early-data	1
expect-ct	
forwarded	
if-range	
origin	
purpose	prefetch
server	
timing-allow-origin	*
upgrade-insecure-requests	1
user-agent	
x-forwarded-for	
x-frame-options	deny
x-frame-options	sameorigin""".split("\n")]


class Blocked(Exception):
    """These headers use table entries that have not arrived yet."""


def _varint(b, i):
    n = 1 << (b[i] >> 6)
    if i + n > len(b):
        raise IndexError
    return int.from_bytes(b[i:i + n], "big") & (1 << (8 * n - 2)) - 1, i + n


def _text(b, i, bits):
    """A string whose length has this many bits, with the compression flag just before them."""
    packed = b[i] & 1 << bits
    n, i = Hpack._number(b, i, bits)
    if i + n > len(b):
        raise IndexError
    raw = bytes(b[i:i + n])
    return (unhuffman(raw) if packed else raw).decode("utf-8", "replace"), i + n


class Table:
    """The headers that one side has stored. Nothing is ever removed, since later headers can't refer to removed ones."""

    def __init__(self):
        self.rows, self.buffer, self.capacity = [], bytearray(), 0

    def feed(self, data):
        self.buffer += data
        b, i = self.buffer, 0
        try:
            while i < len(b) and len(self.rows) < MAX_TABLE:
                first, at = b[i], i
                if first & 128:
                    n, at = Hpack._number(b, at, 6)
                    name = STATIC[n][0] if first & 64 else self._back(n)[0]
                    value, at = _text(b, at, 7)
                    self.rows.append((name, value))
                elif first & 64:
                    name, at = _text(b, at, 5)
                    value, at = _text(b, at, 7)
                    self.rows.append((name, value))
                elif first & 32:
                    _, at = Hpack._number(b, at, 5)
                else:
                    n, at = Hpack._number(b, at, 5)
                    self.rows.append(self._back(n))
                i = at
        except IndexError:
            pass  # The rest of this instruction comes later.
        del b[:i]

    def _back(self, n):
        if n >= len(self.rows):
            raise ValueError
        return self.rows[-1 - n]

    def _row(self, n):
        if not 0 <= n < len(self.rows):
            raise ValueError
        return self.rows[n]

    def decode(self, b):
        """[(name, value)]. Raises Blocked if it has to wait."""
        need, i = Hpack._number(b, 0, 8)
        most = self.capacity // 32
        if need:
            if not most:
                raise Blocked
            top = len(self.rows) + most
            need += top // (2 * most) * 2 * most - 1
            if need > top:
                need -= 2 * most
            if need > len(self.rows):
                raise Blocked
        minus = b[i] & 128
        delta, i = Hpack._number(b, i, 7)
        base, out = need - delta - 1 if minus else need + delta, []
        while i < len(b):
            first = b[i]
            if first & 128:
                n, i = Hpack._number(b, i, 6)
                out.append(STATIC[n] if first & 64 else self._row(base - 1 - n))
            elif first & 64:
                n, i = Hpack._number(b, i, 4)
                name = (STATIC[n] if first & 16 else self._row(base - 1 - n))[0]
                value, i = _text(b, i, 7)
                out.append((name, value))
            elif first & 32:
                name, i = _text(b, i, 3)
                value, i = _text(b, i, 7)
                out.append((name, value))
            elif first & 16:
                n, i = Hpack._number(b, i, 4)
                out.append(self._row(base + n))
            else:
                n, i = Hpack._number(b, i, 3)
                name = self._row(base + n)[0]
                value, i = _text(b, i, 7)
                out.append((name, value))
        return out


class _Stream:
    def __init__(self):
        self.buffer, self.kind, self.left, self.skip, self.last, self.dead = bytearray(), None, 0, 0, False, False


class Http3:
    def __init__(self):
        self.tables = {"client": Table(), "server": Table()}
        self.streams, self.blocked = {}, set()
        self.messages = {"client": {}, "server": {}}  # {stream: [headers, body, complete]}

    def feed(self, side, number, data, last):
        s = self.streams.get((side, number))
        if s is None:
            s = self.streams[side, number] = _Stream()
        s.buffer += data
        s.last = s.last or last
        if s.dead:
            s.buffer.clear()
            return
        try:
            if number & 2:
                self._one_way(side, s)
            elif not number & 1:
                self._message(side, number, s)
        except (IndexError, ValueError):
            s.dead = True

    def _one_way(self, side, s):
        if s.kind is None:
            try:
                s.kind, i = _varint(s.buffer, 0)
            except IndexError:
                return
            del s.buffer[:i]
        if s.kind == 2:
            self.tables[side].feed(bytes(s.buffer))
            s.buffer.clear()
            self._retry(side)
        elif s.kind == 0:
            for kind, body in self._frames(s):
                if kind == 4:
                    i = 0
                    while i < len(body):
                        key, i = _varint(body, i)
                        value, i = _varint(body, i)
                        if key == 1:  # How large a table the other side may use when it writes to this one.
                            other = "server" if side == "client" else "client"
                            self.tables[other].capacity = value
                            self._retry(other)
        else:
            s.buffer.clear()

    def _retry(self, side):
        for number in [n for w, n in self.blocked if w == side]:
            self.blocked.discard((side, number))
            self.feed(side, number, b"", False)

    @staticmethod
    def _frames(s):
        """Whole frames only."""
        while s.buffer:
            try:
                kind, i = _varint(s.buffer, 0)
                n, i = _varint(s.buffer, i)
            except IndexError:
                return
            if n > MAX_FRAME:
                raise ValueError
            if i + n > len(s.buffer):
                return
            body = bytes(s.buffer[i:i + n])
            del s.buffer[:i + n]
            yield kind, body

    def _message(self, side, number, s):
        mine = self.messages[side]
        while True:
            if s.left:
                part = s.buffer[:s.left]
                if s.skip == 0 and number in mine:
                    mine[number][1] += part
                del s.buffer[:len(part)]
                s.left -= len(part)
                if s.left:
                    return
            if not s.buffer:
                break
            try:
                kind, i = _varint(s.buffer, 0)
                n, i = _varint(s.buffer, i)
            except IndexError:
                return
            if kind != 1:  # Contents are taken as they come. Other frames are skipped.
                del s.buffer[:i]
                s.left, s.skip = n, kind
                continue
            if n > MAX_FRAME:
                raise ValueError
            if i + n > len(s.buffer):
                return
            try:
                fields = self.tables[side].decode(bytes(s.buffer[i:i + n]))
            except Blocked:
                self.blocked.add((side, number))
                return
            del s.buffer[:i + n]
            if number not in mine and not dict(fields).get(":status", "").startswith("1"):  # Later headers are trailers.
                mine[number] = [first_values(fields), bytearray(), False]
        if s.last and number in mine:
            mine[number][2] = True
