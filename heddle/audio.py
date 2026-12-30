"""Turns the G.711 audio of a call into a WAV file, and estimates call quality."""
import array
import sys
import wave

RATE = 8000
MAX_SECONDS = 3600


def _ulaw(b):
    b = ~b & 0xFF
    v = (((b & 15) << 3) + 0x84 << (b >> 4 & 7)) - 0x84
    return -v if b & 0x80 else v


def _alaw(b):
    b ^= 0x55
    part, v = b >> 4 & 7, (b & 15) << 4
    v = v + 8 if part == 0 else v + 0x108 << part - 1
    return v if b & 0x80 else -v


TABLES = {"PCMU": [_ulaw(b) for b in range(256)], "PCMA": [_alaw(b) for b in range(256)]}


def media(data, start, end):
    """The audio bytes of an RTP packet, without its header and padding."""
    b = data[start:end]
    if len(b) < 12:
        return b""
    head, stop = 12 + (b[0] & 15) * 4, len(b)
    if b[0] & 16 and head + 4 <= stop:
        head += 4 + int.from_bytes(b[head + 2:head + 4], "big") * 4
    if b[0] & 32 and b[-1] <= stop:
        stop -= b[-1]
    return bytes(b[head:stop])


def track(packets, codec):
    """(arrival time of the first packet, samples) of one stream, with silence for missing packets."""
    out, first, table, origin = array.array("h"), None, TABLES[codec], None
    parts, last = [], None
    for p in packets:
        raw = int.from_bytes(p.data[p.pay + 4:p.pay + 8], "big")
        if last is None:
            first, last = p.ts, raw
        step = ((raw - last + 0x80000000) & 0xFFFFFFFF) - 0x80000000
        if abs(step) > 60 * RATE:  # The sender started a new clock. Go by the arrival time.
            origin = (origin or 0) + max(0, round((p.ts - before) * RATE))
        else:
            origin = (origin or 0) + step
        last, before = raw, p.ts
        parts.append((origin, media(p.data, p.pay, p.end)))
    if not parts:
        return None
    low = min(at for at, _ in parts)
    top = min(MAX_SECONDS * RATE, max(at + len(b) for at, b in parts) - low)
    out = array.array("h", bytes(2 * top))
    for at, b in parts:
        at -= low
        b = b[:max(0, top - at)]
        out[at:at + len(b)] = array.array("h", [table[x] for x in b])
    return first + (low - parts[0][0]) / RATE, out


def call_tracks(packets, call):
    """The playable streams of a call: [(direction, start, samples)]."""
    groups = {}
    for p in packets:
        if p.call == call and p.proto == "RTP" and p.end - p.pay > 12:
            codec = p.info.split(",")[0]
            if codec in TABLES:
                key = p.data[p.pay + 8:p.pay + 12], p.src, p.sport, p.dst, p.dport, codec
                groups.setdefault(key, []).append(p)
    out = []
    for key, pk in groups.items():
        start, samples = track(pk, key[-1])
        out.append((pk[0].dir, start, samples))
    return out


def write_wav(f, tracks):
    """Received audio on the left, sent audio on the right. Returns the length in seconds."""
    zero = min(t[1] for t in tracks)
    place = [(max(0, round((start - zero) * RATE)), way, s) for way, start, s in tracks]
    size = min(MAX_SECONDS * RATE, max(at + len(s) for at, _, s in place))
    sides = [array.array("h", bytes(2 * size)) for _ in range(2)]
    sides_used = {way for _, way, _ in place}
    for n, (at, way, s) in enumerate(place):
        side = sides[n % 2 if len(sides_used) == 1 else way == "out"]
        s = s[:max(0, size - at)]
        if any(side[at:at + len(s)]):  # Two streams on one side at once are mixed.
            s = array.array("h", [max(-32768, min(32767, a + b)) for a, b in zip(s, side[at:at + len(s)])])
        side[at:at + len(s)] = s
    both = array.array("h", bytes(4 * size))
    both[0::2], both[1::2] = sides
    if sys.byteorder == "big":
        both.byteswap()
    with wave.open(f, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(both.tobytes())
    return size / RATE


# Codec: impairment and resistance to loss (ITU-T G.113).
CODECS = {"PCMU": (0, 25.1), "PCMA": (0, 25.1), "G729": (11, 19.0), "G723": (15, 16.1)}


def quality(codec, loss, jitter):
    """Estimated mean opinion score from 1 to 4.4 (ITU-T G.107), or None for other codecs.

    loss is a fraction and jitter is in ms. The real delay between the callers can't be seen here,
    so only the delay that this jitter forces on the listener's buffer counts.
    """
    if codec not in CODECS:
        return None
    base, robust = CODECS[codec]
    delay = 20 + 2 * jitter
    r = 93.2 - 0.024 * delay - 0.11 * max(0, delay - 177.3)
    r -= base + (95 - base) * loss * 100 / (loss * 100 + robust)
    if r <= 0:
        return 1.0
    return max(1.0, min(4.5, 1 + 0.035 * r + r * (r - 60) * (100 - r) * 7e-6))
