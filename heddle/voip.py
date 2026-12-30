"""SIP calls and their RTP streams, with packet loss and jitter as defined in RFC 3550."""
import collections
import re

from .audio import quality

MAX_CALLS = 500
GRACE = 5  # Seconds after a call ends in which its ports still count as audio.
# Payload types with a fixed meaning: codec and clock rate (RFC 3551).
STATIC = {0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000), 8: ("PCMA", 8000), 9: ("G722", 8000),
          13: ("CN", 8000), 15: ("G728", 8000), 18: ("G729", 8000), 26: ("JPEG", 90000), 31: ("H261", 90000),
          34: ("H263", 90000)}
SIDE = {"telephone-event", "CN"}  # Sent beside the audio with their own timing.
SHORT = {"i": "call-id", "f": "from", "t": "to", "c": "content-type", "l": "content-length"}
WINDOW = 1024
MASK = (1 << WINDOW) - 1


def parse_sip(raw):
    """(first line, {header: value}, body), with the first value of each header."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("utf-8", "replace").split("\r\n")
    fields = {}
    for line in lines[1:]:
        key, colon, value = line.partition(":")
        key = key.strip().lower()
        if colon:
            fields.setdefault(SHORT.get(key, key), value.strip())
    return lines[0], fields, body.decode("utf-8", "replace")


def party(value):
    """'"Ann" <sip:ann@example.com>;tag=1' becomes 'Ann (ann@example.com)'."""
    m = re.match(r'\s*(?:"((?:[^"\\]|\\.)*)"|([^<"]*))\s*<([^>]*)>', value)
    name, uri = ((m[1] or m[2] or "").strip(), m[3]) if m else ("", value.split(";")[0].strip())
    uri = re.sub(r"^(sips?|tel):", "", uri).split(";")[0].split("?")[0]
    text = "%s (%s)" % (name, uri) if name and name != uri else uri
    return "".join(c if c.isprintable() else "." for c in text)[:120]


def parse_sdp(body):
    """[(address, port, control port, {payload type: (codec, clock)})] for each audio or video line."""
    out, address, now = [], "", None
    for line in body.splitlines():
        kind, value = line[:2], line[2:].strip()
        if kind == "c=":
            parts = value.split()
            if len(parts) == 3:
                ip = parts[2].split("/")[0]
                if now is None:
                    address = ip
                else:
                    now[0] = ip
        elif kind == "m=":
            parts = value.split()
            now = [address, 0, 0, {}]
            if len(parts) > 3 and parts[0] in ("audio", "video") and parts[1].split("/")[0].isdecimal():
                now[1] = int(parts[1].split("/")[0])
                now[2] = now[1] + 1
                now[3] = {int(t): STATIC.get(int(t), ("type " + t, 90000 if parts[0] == "video" else 8000))
                          for t in parts[3:] if t.isdecimal()}
                now.append("SAVP" in parts[2])
                out.append(now)
        elif now and kind == "a=":
            m = re.match(r"rtpmap:(\d{1,3}) ([\w.-]+)/(\d{1,6})", value, re.A)
            if m and int(m[3]):
                now[3][int(m[1])] = (m[2], int(m[3]))
            m = re.match(r"rtcp:(\d{1,5})", value, re.A)
            if m:
                now[2] = int(m[1])
    for x in out:
        if x.pop():  # Encrypted audio: its timing can be measured, but it can't be played.
            x[3] = {k: (name if name in SIDE else name + " encrypted", clock) for k, (name, clock) in x[3].items()}
    return [tuple(x) for x in out if x[0] and 0 < x[1] < 65536]


class Call:
    def __init__(self, number, key, fields, ts):
        self.id, self.key = number, key
        self.source, self.target = party(fields.get("from", "")), party(fields.get("to", ""))
        self.state, self.start, self.last = "Calling", ts, ts
        self.answered = self.ended = None
        self.streams, self.media = {}, {}


class Stream:
    def __init__(self, p, ssrc):
        self.ssrc, self.dir = ssrc, p.dir
        self.src, self.sport, self.dst, self.dport = p.src, p.sport, p.dst, p.dport
        self.codec, self.clock = "", 0
        self.first = self.last = p.ts
        self.packets = self.bytes = self.unique = self.late = self.earlier = 0
        self.base = self.top = None
        self.window, self.odd = 0, None
        self.before = None  # Arrival and RTP time of the previous audio packet.
        self.jitter = self.jitter_max = self.jitter_sum = 0.0
        self.jitter_n = 0

    def add(self, ts, seq, stamp, codec, clock, size):
        self.packets += 1
        self.bytes += size
        self.last = max(self.last, ts)
        if not self._order(seq) or codec in SIDE:
            return
        if (codec, clock) != (self.codec, self.clock):
            self.codec, self.clock, self.before = codec, clock, None
        if self.before:
            gone = ((stamp - self.before[1] + 0x80000000) & 0xFFFFFFFF) - 0x80000000
            d = abs((ts - self.before[0]) * clock - gone)
            self.jitter += (d - self.jitter) / 16
            ms = self.jitter / clock * 1000
            self.jitter_max = max(self.jitter_max, ms)
            self.jitter_sum += ms
            self.jitter_n += 1
        self.before = ts, stamp

    def _order(self, seq):
        """Account for a sequence number. False if the packet is a repeat or doesn't belong."""
        if self.top is None:
            self.base = self.top = seq
            self.window = self.unique = 1
            return True
        ahead = (seq - self.top) & 0xFFFF
        if 0 < ahead < 3000:
            self.top += ahead
            self.window = (self.window << ahead | 1) & MASK
        elif ahead == 0 or ahead > 65536 - WINDOW:
            back = -ahead & 0xFFFF
            if self.window >> back & 1:
                return False
            self.window |= 1 << back
            self.base = min(self.base, self.top - back)
            self.late += 1
        elif self.odd == seq:  # Two in a row after a big jump: the sender started again.
            self.earlier += self.top - self.base + 1
            self.base, self.top, self.window, self.before = seq - 1, seq, 3, None
            self.unique += 1  # And the packet before this one, which was set aside.
        else:
            self.odd = (seq + 1) & 0xFFFF
            return False
        self.odd = None
        self.unique += 1
        return True

    def expected(self):
        return self.earlier + (self.top - self.base + 1 if self.top is not None else 0)

    def row(self):
        want = self.expected()
        lost = max(0, want - self.unique)
        jitter = self.jitter_sum / self.jitter_n if self.jitter_n else 0.0
        return {"quality": quality(self.codec, lost / want if want else 0, jitter) if self.unique > 10 else None,
                "dir": self.dir, "src": self.src, "sport": self.sport, "dst": self.dst, "dport": self.dport,
                "codec": self.codec, "packets": self.packets, "lost": lost, "expected": want,
                "loss": lost / want if want else 0.0, "late": self.late, "bytes": self.bytes,
                "jitter": jitter, "jitter_max": self.jitter_max,
                "first": self.first, "last": self.last, "ssrc": self.ssrc}


class Voip:
    def __init__(self):
        self.calls, self.media, self.next_id = collections.OrderedDict(), {}, 1

    # ---- before a packet is stored ----
    def classify(self, p):
        """Recognize RTP and RTCP by the ports that SIP agreed on, since they carry no other mark."""
        if p.proto != "UDP" or not self.media:
            return
        hit = self.media.get((p.dst, p.dport)) or self.media.get((p.src, p.sport))
        b, i, n = p.data, p.pay, p.end - p.pay
        if not hit or n < 8 or b[i] >> 6 != 2:
            return
        call, control, codecs = hit
        if call.ended and p.ts > call.ended + GRACE:
            return
        kind = b[i + 1]
        if 192 <= kind <= 223:
            p.proto, p.info = "RTCP", {200: "Sender report", 201: "Receiver report", 202: "Description", 203: "Goodbye"}.get(
                kind, "Type %d" % kind)
        elif n >= 12 and not control:
            codec = codecs.get(kind & 127) or STATIC.get(kind & 127) or ("type %d" % (kind & 127), 8000)
            p.proto, p.info = "RTP", "%s, sequence %d, time %d%s" % (
                codec[0], b[i + 2] << 8 | b[i + 3], int.from_bytes(b[i + 4:i + 8], "big"), ", mark" if kind & 128 else "")
        else:
            return
        p.protos += (p.proto.lower(),)
        p.call = call.id

    # ---- after it is stored ----
    def track(self, p):
        if p.proto == "SIP":
            self._sip(p)
        elif p.proto == "RTP":
            self._rtp(p)

    def _rtp(self, p):
        call, _, codecs = self.media.get((p.dst, p.dport)) or self.media[(p.src, p.sport)]
        b, i = p.data, p.pay
        ssrc = int.from_bytes(b[i + 8:i + 12], "big")
        key = ssrc, p.src, p.sport, p.dst, p.dport
        s = call.streams.get(key)
        if s is None:
            if len(call.streams) >= 32:
                return
            s = call.streams[key] = Stream(p, ssrc)
        kind = b[i + 1] & 127
        codec, clock = codecs.get(kind) or STATIC.get(kind) or ("type %d" % kind, 8000)
        s.add(p.ts, b[i + 2] << 8 | b[i + 3], int.from_bytes(b[i + 4:i + 8], "big"), codec, clock, p.length)
        call.last = max(call.last, p.ts)

    def _sip(self, p):
        first, fields, body = parse_sip(p.data[p.pay:p.end])
        key = fields.get("call-id")
        asked = fields.get("cseq", "").split()
        method = asked[1].upper() if len(asked) > 1 else first.split(" ")[0].upper()
        if not key:
            return
        call = self.calls.get(key)
        if call is None:
            if method != "INVITE":
                return
            while len(self.calls) >= MAX_CALLS:
                old = self.calls.popitem(last=False)[1]
                for end in old.media:
                    if self.media.get(end, (None,))[0] is old:
                        del self.media[end]
            call = self.calls[key] = Call(self.next_id, key, fields, p.ts)
            self.next_id += 1
        p.call = call.id
        call.last = max(call.last, p.ts)
        m = re.match(r"SIP/2\.0 (\d{3}) ?(.*)", first)
        if m:
            self._answer(call, method, int(m[1]), m[2], p.ts)
        elif method == "BYE":
            self._end(call, "Ended", p.ts)
        elif method == "CANCEL" and not call.answered:
            self._end(call, "Canceled", p.ts)
        if "sdp" in fields.get("content-type", "").lower() and not call.ended:
            for ip, port, control, codecs in parse_sdp(body)[:8]:
                if len(call.media) < 64:
                    for end, value in (((ip, control), (call, True, codecs)), ((ip, port), (call, False, codecs))):
                        self.media[end] = value
                        call.media[end] = True

    def _answer(self, call, method, code, reason, ts):
        if method != "INVITE" or call.answered or call.ended:
            return
        if code in (180, 181, 182, 183):
            call.state = "Ringing"
        elif 200 <= code < 300:
            call.state, call.answered = "In call", ts
        elif code in (486, 600):
            self._end(call, "Busy", ts)
        elif code == 487:
            self._end(call, "Canceled", ts)
        elif code >= 300 and code not in (401, 407):  # Those two only ask the caller to sign in.
            self._end(call, "Failed: %d %s" % (code, "".join(c for c in reason if c.isprintable())[:40]), ts)

    @staticmethod
    def _end(call, state, ts):
        if not call.ended:
            call.state, call.ended = state, ts

    def rows(self):
        out = []
        for c in self.calls.values():
            streams = [s.row() for s in c.streams.values()]
            out.append({"id": c.id, "from": c.source, "to": c.target, "state": c.state, "start": c.start,
                        "duration": max(0, (c.ended or c.last) - c.answered) if c.answered else 0.0,
                        "streams": streams})
        return out
