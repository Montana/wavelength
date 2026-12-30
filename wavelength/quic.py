"""Reads QUIC (RFC 9000, 9001 and 9369).

The first packets are only scrambled with a key that everyone can work out, so the website name is always readable.
Everything after that needs keys that the browser saved itself, as in tls.py.
"""
import heapq
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .http3 import Http3
from .tls import RETRY, SUITES, expand

# Version: (salt, start of the key labels, what the two type bits of a long header mean).
VERSIONS = {1: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), b"quic ", ("initial", "early", "handshake", "retry")),
            0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), b"quicv2 ", ("retry", "initial", "early", "handshake"))}
MAX_HELLO = 65536
MAX_WAITING = 5000
# Frames that hold nothing but a number of variable-length integers.
PLAIN = {0: 0, 1: 0, 4: 3, 5: 2, 0x10: 1, 0x11: 2, 0x12: 1, 0x13: 1, 0x14: 1, 0x15: 2, 0x16: 1, 0x17: 1, 0x19: 1, 0x1E: 0, 0x1F: 0,
         0x24: 4, 0xAC: 0, 0xAF: 4}


def varint(b, i):
    n = 1 << (b[i] >> 6)
    if i + n > len(b):
        raise IndexError
    return int.from_bytes(b[i:i + n], "big") & (1 << (8 * n - 2)) - 1, i + n


class _Keys:
    def __init__(self, secret, suite, label, mask=None):
        name, cipher, size = suite
        self.secret, self.suite, self.label = secret, suite, label
        self.aead, self.iv = cipher(expand(secret, label + b"key", size, name)), expand(secret, label + b"iv", 12, name)
        if mask is None:
            hp = expand(secret, label + b"hp", size, name)
            if cipher is AESGCM:
                ecb = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
                mask = ecb.update
            else:
                def mask(sample):
                    return Cipher(algorithms.ChaCha20(hp, sample), None).encryptor().update(bytes(5))
        self.mask = mask

    def following(self):
        """The keys after a key update. The header protection stays the same."""
        return _Keys(expand(self.secret, self.label + b"ku", len(self.secret), self.suite[0]), self.suite, self.label, self.mask)

    def unmask(self, b, start, at, end, largest):
        """(first byte, header, packet number, position of the contents)."""
        sample = b[at + 4:at + 20]
        if len(sample) < 16 or at + 20 > end:
            return None
        mask = self.mask(sample)
        first = b[start] ^ mask[0] & (15 if b[start] & 128 else 31)
        n = (first & 3) + 1
        raw = bytes(x ^ y for x, y in zip(b[at:at + n], mask[1:]))
        number, window, expected = int.from_bytes(raw, "big"), 1 << 8 * n, largest + 1
        number |= expected & ~(window - 1)
        if number <= expected - window // 2 and number < (1 << 62) - window:
            number += window
        elif number > expected + window // 2 and number >= window:
            number -= window
        return first, bytes([first]) + b[start + 1:at] + raw, number, at + n

    def open(self, b, head, number, at, end):
        nonce = (int.from_bytes(self.iv, "big") ^ number).to_bytes(12, "big")
        try:
            return self.aead.decrypt(nonce, b[at:end], head)
        except (InvalidTag, ValueError):
            return None


class _Order:
    """Puts pieces with an offset in order."""

    def __init__(self):
        self.next, self.held, self.end = 0, [], None

    def add(self, offset, data):
        """The bytes that now follow on."""
        if offset > self.next:
            heapq.heappush(self.held, (offset, data))
            return b""
        out = bytearray(data[self.next - offset:])
        while self.held and self.held[0][0] <= self.next + len(out):
            offset, data = heapq.heappop(self.held)
            out += data[self.next + len(out) - offset:]
        self.next += len(out)
        return bytes(out)


def host_name(m):
    """(server name, application protocols) from a client hello."""
    at = 39 + m[38]
    at += 2 + int.from_bytes(m[at:at + 2], "big")
    at += 1 + m[at] + 2
    host, apps = "", []
    while at + 4 <= len(m):
        code, n = int.from_bytes(m[at:at + 2], "big"), int.from_bytes(m[at + 2:at + 4], "big")
        body, at = m[at + 4:at + 4 + n], at + 4 + n
        if code == 0 and len(body) > 5 and body[2] == 0:
            name = body[5:5 + int.from_bytes(body[3:5], "big")].decode("latin-1")
            if name.isascii() and name.isprintable() and " " not in name:
                host = name[:255]
        elif code == 16:
            i = 2
            while i < len(body):
                apps.append(body[i + 1:i + 1 + body[i]])
                i += 1 + body[i]
    return host, apps


class Opening:
    """Follows the start of a connection, up to the website name."""

    def __init__(self):
        self.client = self.version = self.random = self.first = None
        self.initial, self.largest, self.hello, self.talk = {}, {}, {}, {}
        self.host, self.apps, self.seen, self.done = "", [], 0, False

    def feed(self, way, b):
        """b is one datagram. It can hold several packets."""
        i = 0
        try:
            while i < len(b) and not self.done:
                if not b[i] & 128:
                    return self._short(way, b, i)
                i = self._long(way, b, i)
        except IndexError:
            pass  # Damaged, cut off, or not QUIC.

    def _long(self, way, b, i):
        version = int.from_bytes(b[i + 1:i + 5], "big")
        if version not in VERSIONS:
            return len(b)
        _, label, kinds = VERSIONS[version]
        kind, at = kinds[b[i] >> 4 & 3], i + 6 + b[i + 5]
        to = b[i + 6:at]
        sender, at = b[at + 1:at + 1 + b[at]], at + 1 + b[at]
        if kind == "retry":
            return len(b)
        if kind == "initial":
            n, at = varint(b, at)
            at += n
        size, at = varint(b, at)
        end = at + size
        if end > len(b) or len(to) > 20 or len(sender) > 20:
            return len(b)
        if kind == "initial":
            self._initial(way, b, i, at, end, version, to, sender)
        else:
            self._later(way, kind, b, i, at, end, sender)
        return end

    def _set_initial(self, way, version, to):
        salt, label, _ = VERSIONS[version]
        secret = hmac.new(salt, to, "sha256").digest()
        other = "in" if way == "out" else "out"
        self.initial = {w: _Keys(expand(secret, side, 32, "sha256"), SUITES[0x1301], label)
                        for w, side in ((way, b"client in"), (other, b"server in"))}

    def _initial(self, way, b, i, at, end, version, to, sender):
        self.seen += 1
        text = self._try(way, b, i, at, end) if self.initial else None
        if text is None and self.client in (None, way):  # The first packet, or a new start after a retry.
            old = self.initial
            self._set_initial(way, version, to)
            text = self._try(way, b, i, at, end)
            if text is None:
                self.initial = old
            else:
                self.client, self.version = way, version
        if text is not None:
            self._opened(way, sender)
            self._frames(way, text, True)

    def _try(self, way, b, i, at, end):
        got = self.initial[way].unmask(b, i, at, end, self.largest.get(way, -1))
        text = self.initial[way].open(b, got[1], got[2], got[3], end) if got else None
        if text is not None:
            self.largest[way] = max(self.largest.get(way, -1), got[2])
        return text

    def _frames(self, way, b, initial):
        i = 0
        while i < len(b):
            if b[i] == 0:
                i += 1
                continue
            kind, i = varint(b, i)
            if kind in PLAIN:
                for _ in range(PLAIN[kind]):
                    _, i = varint(b, i)
            elif kind in (2, 3):
                _, i = varint(b, i)
                _, i = varint(b, i)
                count, i = varint(b, i)
                for _ in range(1 + 2 * count + (3 if kind == 3 else 0)):
                    _, i = varint(b, i)
            elif kind == 6:
                offset, i = varint(b, i)
                n, i = varint(b, i)
                if initial:
                    self._crypto(way, offset, b[i:i + n])
                i += n
            elif kind == 7:
                n, i = varint(b, i)
                i += n
            elif 8 <= kind <= 15:
                number, i = varint(b, i)
                offset, i = varint(b, i) if kind & 4 else (0, i)
                n, i = varint(b, i) if kind & 2 else (len(b) - i, i)
                if i + n > len(b):
                    return
                self._stream(way, number, offset, b[i:i + n], kind & 1)
                i += n
            elif kind == 0x18:
                _, i = varint(b, i)
                _, i = varint(b, i)
                i += 1 + b[i] + 16
            elif kind in (0x1A, 0x1B):
                i += 8
            else:  # The connection is closing, or something this doesn't know.
                return

    def _crypto(self, way, offset, data):
        if offset + len(data) > MAX_HELLO:
            return
        talk = self.talk.setdefault(way, bytearray())
        talk += self.hello.setdefault(way, _Order()).add(offset, data)
        while len(talk) >= 4 and len(talk) >= 4 + int.from_bytes(talk[1:4], "big"):
            n = 4 + int.from_bytes(talk[1:4], "big")
            message = bytes(talk[:n])
            del talk[:n]
            if message[0] == 1 and way == self.client:
                self.random = message[6:38]
                self.host, self.apps = host_name(message)
                self._hello()
            elif message[0] == 2 and way != self.client and message[6:38] != RETRY:
                at = 39 + message[38]
                self._suite(int.from_bytes(message[at:at + 2], "big"))

    def _hello(self):
        self.done = True

    def _short(self, way, b, i):
        pass

    def _opened(self, way, sender):
        pass

    def _later(self, way, kind, b, i, at, end, sender):
        pass

    def _suite(self, number):
        pass

    def _stream(self, way, number, offset, data, last):
        pass


class Session(Opening):
    """Decrypts a whole connection."""

    def __init__(self, keys, limit):
        super().__init__()
        self.keys, self.limit, self.size, self.cut = keys, limit, 0, False
        self.found, self.suite, self.problem = None, None, ""
        self.lengths, self.waiting, self.flow, self.phase, self.top = {}, [], {}, {}, {"in": -1, "out": -1}
        self.early, self.streams, self.http, self.raw, self.failed = None, {}, Http3(), {}, 0

    def _hello(self):
        self.found = self.keys.get(self.random)
        if not self.found:
            self.problem, self.done = "The key file has no keys for this connection.", True

    def _suite(self, number):
        if not self.found:
            return
        self.suite = SUITES.get(number)
        if not self.suite:
            self.problem, self.done = "Cipher 0x%04x is not supported." % number, True
            return
        label = VERSIONS[self.version][1]
        for way in ("in", "out"):
            secret = self.found.get(("CLIENT" if way == self.client else "SERVER") + "_TRAFFIC_SECRET_0")
            if secret:
                now = _Keys(secret, self.suite, label)
                self.flow[way], self.phase[way] = [None, now, now.following()], 0
        if self.found.get("CLIENT_EARLY_TRAFFIC_SECRET"):
            self.early = _Keys(self.found["CLIENT_EARLY_TRAFFIC_SECRET"], self.suite, label)
        waiting, self.waiting = self.waiting, []
        for job in waiting:
            self._open(*job)

    def _opened(self, way, sender):
        self.lengths["in" if way == "out" else "out"] = len(sender)  # Later packets name the receiver, without a length.

    def _later(self, way, kind, b, i, at, end, sender):
        if self.client and way != self.client:
            self._opened(way, sender)
        if kind == "early":
            self._keep(way, b, i, at, end, True)

    def _short(self, way, b, i):
        if way in self.lengths and any(b[i:]):  # Some fill the rest of a datagram with zeros.
            self._keep(way, b, i, i + 1 + self.lengths[way], len(b), False)

    def _keep(self, *job):
        if self.suite:
            self._open(*job)
        elif len(self.waiting) < MAX_WAITING:
            self.waiting.append(job)

    def _open(self, way, b, i, at, end, early):
        if early:
            got = self.early.unmask(b, i, at, end, self.top[way]) if self.early else None
            text = self.early.open(b, *got[1:], end) if got else None
        elif way not in self.flow:
            return
        else:
            keys = self.flow[way]
            got = keys[1].unmask(b, i, at, end, self.top[way])
            if not got:
                return
            if bool(got[0] & 4) == bool(self.phase[way]):
                text = keys[1].open(b, *got[1:], end)
            else:
                text = keys[2].open(b, *got[1:], end)
                if text is not None:
                    self.flow[way], self.phase[way] = [keys[1], keys[2], keys[2].following()], not self.phase[way]
                elif keys[0]:  # Late, from before the last key update.
                    text = keys[0].open(b, *got[1:], end)
        if text is None:
            self.failed += 1
            return
        self.top[way] = max(self.top[way], got[2])
        try:
            self._frames(way, text, False)
        except IndexError:
            pass

    def _stream(self, way, number, offset, data, last):
        order = self.streams.get((way, number))
        if order is None:
            order = self.streams[way, number] = _Order()
        if last:
            order.end = offset + len(data)
        self.size += len(data)
        if self.size > self.limit:
            self.cut = self.done = True
            return
        fresh = order.add(offset, data)
        if not self.apps or b"h3" in self.apps:
            self.http.feed("client" if way == self.client else "server", number, fresh, order.next == order.end)
        elif fresh:
            self.raw.setdefault((number, way != self.client), bytearray()).extend(fresh)


def decrypt(datagrams, keys, limit=20_000_000):
    """datagrams: [(direction, bytes)]. Returns a Session, whose problem says what went wrong."""
    s = Session(keys, limit)
    for way, data in datagrams:
        s.feed(way, data)
        if s.done:
            break
    if s.client is None:
        s.problem = "The start of this connection was not captured, so it can't be decrypted."
    elif not s.problem and not s.suite:
        s.problem = "The start of this connection is incomplete, so it can't be decrypted."
    elif not s.problem and s.failed and not s.streams:
        s.problem = "The saved keys don't fit this connection."
    elif not s.problem and any(o.held for o in s.streams.values()):
        s.problem = "Some packets were not captured, so parts are missing."
    return s
