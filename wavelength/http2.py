"""Reads HTTP/2 messages, which most websites use inside TLS."""
from scapy.contrib.http2 import HPackHdrTable, HPackZString

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
STATIC = [(e.name(), e.value()) for _, e in sorted(HPackHdrTable._static_entries.items())]
HUFFMAN = {(size, code): i for i, (code, size) in enumerate(HPackZString.static_huffman_code)}
MAX_HEADERS = 1_000_000


def unhuffman(raw):
    out, code, size = bytearray(), 0, 0
    for byte in raw:
        for bit in range(7, -1, -1):
            code, size = code << 1 | byte >> bit & 1, size + 1
            hit = HUFFMAN.get((size, code))
            if hit is not None:
                if hit == 256:
                    raise ValueError
                out.append(hit)
                code = size = 0
            elif size > 30:
                raise ValueError
    return bytes(out)


class Hpack:
    """Header decompression (RFC 7541) for one direction."""

    def __init__(self):
        self.table, self.size, self.limit = [], 0, 65536

    @staticmethod
    def _number(b, i, bits):
        top = (1 << bits) - 1
        n, i, shift = b[i] & top, i + 1, 0
        while n >= top:
            n, i, shift = n + ((b[i] & 127) << shift), i + 1, shift + 7
            if not b[i - 1] & 128:
                break
            if shift > 28:
                raise ValueError
        return n, i

    def _text(self, b, i):
        packed = b[i] & 128
        n, i = self._number(b, i, 7)
        if i + n > len(b):
            raise IndexError
        raw = b[i:i + n]
        return (unhuffman(raw) if packed else raw).decode("utf-8", "replace"), i + n

    def _entry(self, n):
        if n < 1:
            raise ValueError
        return STATIC[n - 1] if n <= len(STATIC) else self.table[n - len(STATIC) - 1]

    def decode(self, b):
        """[(name, value)]."""
        out, i, total = [], 0, 0
        while i < len(b):
            first = b[i]
            if first & 128:
                n, i = self._number(b, i, 7)
                name, value = self._entry(n)
            elif first & 0xE0 == 0x20:
                self.limit, i = self._number(b, i, 5)
                self._trim()
                continue
            else:
                keep = first & 64
                n, i = self._number(b, i, 6 if keep else 4)
                name, i = (self._entry(n)[0], i) if n else self._text(b, i)
                value, i = self._text(b, i)
                if keep:
                    self.table.insert(0, (name, value))
                    self.size += len(name) + len(value) + 32
                    self._trim()
            total += len(name) + len(value)
            if total > MAX_HEADERS:
                raise ValueError
            out.append((name, value))
        return out

    def _trim(self):
        while self.table and self.size > self.limit:
            name, value = self.table.pop()
            self.size -= len(name) + len(value) + 32


def first_values(fields):
    """{name: value} in the order they were sent. If a name is repeated, the first value counts."""
    out = {}
    for name, value in fields:
        out.setdefault(name, value)
    return out


def messages(raw, client):
    """{stream: [headers, body, complete]} for one direction."""
    out, i, packed, block, on = {}, len(PREFACE) if client and raw.startswith(PREFACE) else 0, Hpack(), None, 0
    ends = 0
    try:
        while i + 9 <= len(raw):
            n, kind, flags = int.from_bytes(raw[i:i + 3], "big"), raw[i + 3], raw[i + 4]
            stream, body = int.from_bytes(raw[i + 5:i + 9], "big") & 0x7FFFFFFF, raw[i + 9:i + 9 + n]
            i += 9 + n
            if kind in (0, 1) and flags & 8 and body:
                body = body[1:max(1, len(body) - body[0])]
            if kind == 0 and stream in out:
                out[stream][1] += body
            elif kind in (1, 5, 9):
                if kind == 1:
                    block, on, ends = body[5:] if flags & 32 else body, stream, flags & 1
                elif kind == 5:  # A pushed response. Its headers still change the shared table.
                    block, on, ends = body[1 if flags & 8 else 0:][4:], 0, 0
                else:
                    block = (block or b"") + body
                if flags & 4:
                    fields = packed.decode(block)
                    status = dict(fields).get(":status", "")
                    if on and not status.startswith("1") and on not in out:  # Later headers are trailers.
                        out[on] = [first_values(fields), bytearray(), False]
                    if ends and on in out:
                        out[on][2] = True
                    block = None
            if kind == 0 and flags & 1 and stream in out:
                out[stream][2] = True
    except (IndexError, ValueError):
        pass  # The table is out of step now, so nothing after this can be read.
    return out
