"""Read and write pcap and pcapng files."""
import struct

MAX_BLOCK = 16 * 1024 * 1024


class CaptureFormatError(Exception):
    pass


def read_packets(f):
    """Yield (timestamp, linktype, data, original_length) from a file-like object.

    A stream cut off in the middle of a record simply ends.
    """
    magic = f.read(4)
    if len(magic) < 4:
        raise CaptureFormatError("The file is empty or too short to be a capture.")
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(f)
        return
    for endian in "<>":
        value = struct.unpack(endian + "I", magic)[0]
        if value in (0xA1B2C3D4, 0xA1B23C4D):
            yield from _pcap(f, endian, 1e-9 if value == 0xA1B23C4D else 1e-6)
            return
    raise CaptureFormatError("This is not a pcap or pcapng file.")


def _pcap(f, e, unit):
    head = f.read(20)
    if len(head) < 20:
        raise CaptureFormatError("The pcap header is incomplete.")
    link = struct.unpack(e + "HHiIII", head)[5] & 0xFFFF
    rec = struct.Struct(e + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        sec, frac, caplen, origlen = rec.unpack(h)
        if caplen > MAX_BLOCK:
            raise CaptureFormatError("The file is damaged: a packet has an impossible length.")
        data = f.read(caplen)
        if len(data) < caplen:
            return
        yield sec + frac * unit, link, data, origlen


def _pcapng(f):
    e, ifaces, first = "<", [], True
    while True:
        if first:
            btype, raw_len = 0x0A0D0D0A, f.read(4)
            first = False
        else:
            h = f.read(8)
            if len(h) < 8:
                return
            btype, raw_len = struct.unpack(e + "I", h[:4])[0], h[4:]
        if len(raw_len) < 4:
            return
        if btype == 0x0A0D0D0A:
            order = f.read(4)
            if order == b"\x4d\x3c\x2b\x1a":
                e = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                e = ">"
            else:
                raise CaptureFormatError("The pcapng section header is damaged.")
            ifaces, used = [], 12
        else:
            used = 8
        total = struct.unpack(e + "I", raw_len)[0]
        if total < used + 4 or total > MAX_BLOCK or total % 4:
            raise CaptureFormatError("The file is damaged: a block has an impossible length.")
        body = f.read(total - used)
        if len(body) < total - used:
            return
        body = body[:-4]
        try:
            if btype == 1:
                link, _, snap = struct.unpack_from(e + "HHI", body)
                ifaces.append((link, *_ts_options(body[8:], e), snap))
            elif btype == 6:
                i, hi, lo, cap, orig = struct.unpack_from(e + "IIIII", body)
                link, unit, offset, _ = ifaces[i]
                yield ((hi << 32) | lo) * unit + offset, link, body[20:20 + cap], orig
            elif btype == 3:
                orig = struct.unpack_from(e + "I", body)[0]
                link, _, _, snap = ifaces[0]
                cap = min(orig, snap) if snap else orig
                yield 0.0, link, body[4:4 + cap], orig
        except (struct.error, IndexError):
            raise CaptureFormatError("The file is damaged: a packet block is malformed.")


def _ts_options(opts, e):
    unit, offset, i = 1e-6, 0, 0
    while i + 4 <= len(opts):
        code, n = struct.unpack_from(e + "HH", opts, i)
        val = opts[i + 4:i + 4 + n]
        if code == 0:
            break
        if code == 9 and n == 1:
            unit = 2.0 ** -(val[0] & 127) if val[0] & 128 else 10.0 ** -val[0]
        elif code == 14 and n == 8:
            offset = struct.unpack(e + "q", val)[0]
        i += 4 + n + (-n % 4)
    return unit, offset


class Writer:
    """Classic pcap writer. The format allows one link type, so other packets are refused."""

    def __init__(self, f, link):
        self.f, self.link = f, link
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link))

    def write(self, ts, link, data, origlen):
        """Write one packet. Returns False if its link type does not match the file."""
        if link != self.link:
            return False
        us = int(round(ts * 1e6))
        self.f.write(struct.pack("<IIII", us // 1000000, us % 1000000, len(data), origlen) + data)
        return True


class NgWriter:
    """pcapng writer. Each link type becomes an interface, so any mix of packets fits in one file."""
    HEAD = 28 + 20  # Bytes before the first packet, with one interface.

    def __init__(self, f):
        self.f, self.links = f, {}
        f.write(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))

    @staticmethod
    def size(n):
        return 32 + n + -n % 4

    def write(self, ts, link, data, origlen):
        if link not in self.links:
            self.links[link] = len(self.links)
            self.f.write(struct.pack("<IIHHII", 1, 20, link, 0, 0, 20))
        us, size = max(0, int(round(ts * 1e6))), self.size(len(data))
        self.f.write(struct.pack("<IIIIIII", 6, size, self.links[link], us >> 32, us & 0xFFFFFFFF, len(data), origlen)
                     + data + bytes(-len(data) % 4) + struct.pack("<I", size))
        return True
