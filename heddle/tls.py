"""Decrypts TLS 1.2 and 1.3 with keys that a browser saved itself (the SSLKEYLOGFILE format).

This only works for programs that the user has told to save their keys. Nothing is intercepted.
"""
import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

MAX_FILE = 100_000_000
# Suite: (hash, cipher, key length). TLS 1.3 suites first, then the TLS 1.2 ones that browsers still use.
SUITES = {0x1301: ("sha256", AESGCM, 16), 0x1302: ("sha384", AESGCM, 32), 0x1303: ("sha256", ChaCha20Poly1305, 32),
          **dict.fromkeys((0x009C, 0x009E, 0xC02B, 0xC02F), ("sha256", AESGCM, 16)),
          **dict.fromkeys((0x009D, 0x009F, 0xC02C, 0xC030), ("sha384", AESGCM, 32)),
          **dict.fromkeys((0xCCA8, 0xCCA9, 0xCCAA), ("sha256", ChaCha20Poly1305, 32))}
RETRY = hashlib.sha256(b"HelloRetryRequest").digest()  # A server hello with this "random" asks for a new client hello.


class KeyLog:
    """Reads the key file again whenever it has changed."""

    def __init__(self, path=""):
        self.path, self.keys, self.mark = path, {}, None

    def load(self):
        """{client random: {label: secret}}. Raises OSError."""
        if not self.path:
            return {}
        info = os.stat(self.path)
        mark = self.path, info.st_mtime_ns, info.st_size
        if mark != self.mark:
            keys = {}
            with open(self.path, "rb") as f:
                for row in f.read(MAX_FILE).splitlines():
                    parts = row.split()
                    if len(parts) == 3 and not row.startswith(b"#"):
                        try:
                            keys.setdefault(bytes.fromhex(parts[1].decode()), {})[parts[0].decode()] = bytes.fromhex(parts[2].decode())
                        except ValueError:
                            pass
            self.keys, self.mark = keys, mark
        return self.keys


def expand(secret, label, size, name):
    """HKDF-Expand-Label of RFC 8446, with an empty context."""
    label = b"tls13 " + label
    info = struct.pack(">HB", size, len(label)) + label + b"\0"
    out, block, n = b"", b"", 1
    while len(out) < size:
        block = hmac.new(secret, block + info + bytes([n]), name).digest()
        out, n = out + block, n + 1
    return out[:size]


def prf(secret, seed, size, name):
    """The TLS 1.2 key function of RFC 5246."""
    out, a = b"", seed
    while len(out) < size:
        a = hmac.new(secret, a, name).digest()
        out += hmac.new(secret, a + seed, name).digest()
    return out[:size]


class _Side:
    """One direction of a connection."""

    def __init__(self):
        self.buffer, self.talk, self.aead, self.secret, self.seq = bytearray(), bytearray(), None, None, 0
        self.iv, self.plain, self.dead = b"", True, False


class Session:
    def __init__(self, keys):
        self.keys, self.sides = keys, {"in": _Side(), "out": _Side()}
        self.client = self.found = self.suite = self.random = self.server_random = None
        self.new, self.out, self.problem = False, [], ""

    def feed(self, way, data, missing):
        side = self.sides[way]
        if missing:
            side.dead = True  # Record numbers are lost, and with them the way to decrypt the rest.
            self.problem = "Some packets were not captured, so the rest can't be decrypted."
        if side.dead:
            return
        side.buffer += data
        at, b = 0, side.buffer
        while at + 5 <= len(b) and not side.dead:
            kind, size = b[at], b[at + 3] << 8 | b[at + 4]
            if kind not in (20, 21, 22, 23, 24) or b[at + 1] != 3 or size > 16640:
                side.dead = True
                break
            if at + 5 + size > len(b):
                break
            self._record(way, side, kind, bytes(b[at:at + 5]), bytes(b[at + 5:at + 5 + size]))
            at += 5 + size
        del b[:at]

    def _record(self, way, side, kind, head, body):
        if self.new:
            if kind == 20:
                return
            if kind == 23 and side.aead:
                body = self._open13(way, side, head, body)
                if body is None:
                    return
                body = body.rstrip(b"\0")
                if not body:
                    return
                kind, body = body[-1], body[:-1]
        elif kind == 20:
            side.plain = False
            return
        elif not side.plain:
            body = self._open12(side, head, body)
            if body is None:
                return
        if kind == 23 and side.aead:
            if self.out and self.out[-1][0] == way:
                self.out[-1][1] += body
            else:
                self.out.append([way, bytearray(body)])
        elif kind == 22:
            side.talk += body
            while len(side.talk) >= 4:
                n = int.from_bytes(side.talk[1:4], "big")
                if len(side.talk) < 4 + n:
                    break
                message = bytes(side.talk[:4 + n])
                del side.talk[:4 + n]
                self._handshake(way, side, message)

    def _fail(self, side):
        side.dead, self.problem = True, "The saved keys don't fit this connection."

    def _open13(self, way, side, head, body):
        nonce = bytes(a ^ b for a, b in zip(side.iv, bytes(4) + side.seq.to_bytes(8, "big")))
        try:
            text = side.aead.decrypt(nonce, body, head)
        except (InvalidTag, ValueError):
            if way == self.client and side.seq == 0:
                return None  # Early data uses another key. The handshake that follows it doesn't.
            return self._fail(side)
        side.seq += 1
        return text

    def _open12(self, side, head, body):
        if side.aead is None:
            return self._fail(side)
        number = side.seq.to_bytes(8, "big")
        try:
            if len(side.iv) == 4:
                nonce, body = side.iv + body[:8], body[8:]
            else:
                nonce = bytes(a ^ b for a, b in zip(side.iv, bytes(4) + number))
            text = side.aead.decrypt(nonce, body, number + head[:3] + struct.pack(">H", len(body) - 16))
        except (InvalidTag, ValueError, struct.error):
            return self._fail(side)
        side.seq += 1
        return text

    def _use(self, side, secret):
        name, cipher, size = self.suite
        side.secret, side.seq = secret, 0
        side.aead, side.iv = cipher(expand(secret, b"key", size, name)), expand(secret, b"iv", 12, name)

    def _handshake(self, way, side, m):
        kind = m[0]
        if kind == 1 and side.aead is None:
            self.client, self.random = way, m[6:38]
            self.found = self.keys.get(self.random)
            if not self.found:
                self.problem = "The key file has no keys for this connection."
        elif kind == 2 and self.client and way != self.client:
            self._server_hello(way, m)
        elif kind == 20 and self.new:
            label = "CLIENT_TRAFFIC_SECRET_0" if way == self.client else "SERVER_TRAFFIC_SECRET_0"
            if self.found.get(label):
                self._use(side, self.found[label])
            else:
                self._fail(side)
        elif kind == 24 and self.new and side.secret:
            self._use(side, expand(side.secret, b"traffic upd", len(side.secret), self.suite[0]))

    def _server_hello(self, way, m):
        self.server_random = m[6:38]
        if self.server_random == RETRY:
            self.new = True  # Only TLS 1.3 does this. The key change message that follows means nothing.
            return
        at = 39 + m[38]
        number = m[at] << 8 | m[at + 1]
        self.suite, at = SUITES.get(number), at + 5
        while at + 4 <= len(m):
            code, n = struct.unpack_from(">HH", m, at)
            if code == 43 and m[at + 4:at + 6] == b"\x03\x04":
                self.new = True
            at += 4 + n
        if not self.found:
            return
        if not self.suite:
            self.problem = "Cipher 0x%04x is not supported." % number
            self.found = None
            return
        client, server = self.sides[self.client], self.sides[way]
        if self.new:
            for side, label in ((client, "CLIENT"), (server, "SERVER")):
                if self.found.get(label + "_HANDSHAKE_TRAFFIC_SECRET"):
                    self._use(side, self.found[label + "_HANDSHAKE_TRAFFIC_SECRET"])
        elif self.found.get("CLIENT_RANDOM"):
            name, cipher, size = self.suite
            fixed = 4 if cipher is AESGCM else 12
            block = prf(self.found["CLIENT_RANDOM"], b"key expansion" + self.server_random + self.random, 2 * (size + fixed), name)
            for i, side in enumerate((client, server)):
                side.aead = cipher(block[i * size:(i + 1) * size])
                side.iv = block[2 * size + i * fixed:2 * size + (i + 1) * fixed]


def decrypt(chunks, keys):
    """chunks as returned by streams.reassemble. Returns ([[direction, bytes, 0]], problem)."""
    s = Session(keys)
    try:
        for way, data, missing in chunks:
            s.feed(way, data, missing)
    except (IndexError, struct.error, ValueError):
        s.problem = "The TLS handshake is damaged."
    if not s.out and not s.problem:
        s.problem = "The start of this connection was not captured, so it can't be decrypted."
    return [[w, bytes(b), 0] for w, b in s.out], s.problem
