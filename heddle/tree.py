"""Full protocol tree for one packet, built by Scapy, with flags split out and checksums checked.

Each node is (label, value, start, end, children). start and end are byte offsets into the
packet, so the hex view can highlight a field, or None when the position isn't known.
"""
import logging
import socket
import struct

from .protocols import NAMES, TEXT

logging.getLogger("scapy").setLevel(logging.CRITICAL)

from scapy.all import conf, load_layer  # noqa: E402
from scapy.packet import NoPayload, Packet, Padding, Raw  # noqa: E402

for _name in ("tls", "http"):
    load_layer(_name)

TITLES = {"802.1Q": "VLAN", "IP": "IPv4", "Raw": "Data"}
LABELS = {"dst": "Destination", "src": "Source", "sport": "Source port", "dport": "Destination port",
          "chksum": "Checksum", "cksum": "Checksum", "len": "Length", "plen": "Payload length",
          "tos": "Type of service",
          "id": "Identification", "frag": "Fragment offset", "ttl": "Time to live", "proto": "Protocol",
          "seq": "Sequence number", "ack": "Acknowledgment number", "urgptr": "Urgent pointer",
          "hwsrc": "Sender MAC", "psrc": "Sender IP", "hwdst": "Target MAC", "pdst": "Target IP",
          "hwtype": "Hardware type", "ptype": "Protocol type", "hwlen": "Hardware size",
          "op": "Operation", "nh": "Next header", "hlim": "Hop limit", "fl": "Flow label",
          "tc": "Traffic class", "qr": "Response", "aa": "Authoritative answer",
          "rd": "Recursion desired", "ra": "Recursion available", "rcode": "Response code",
          "qdcount": "Questions", "ancount": "Answers", "nscount": "Authority records",
          "arcount": "Additional records", "qd": "Question list", "an": "Answer list",
          "ns": "Authority list", "ar": "Additional list", "qname": "Name", "qtype": "Type",
          "qclass": "Class", "rrname": "Name", "rclass": "Class", "rdata": "Data", "msg": "Messages",
          "msgtype": "Message type", "msglen": "Message length", "sid": "Session ID",
          "sidlen": "Session ID length", "comp": "Compression", "ext": "Extensions"}
TCP_FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE",
             "C": "CWR", "N": "NS"}


TCP_BITS = ((0x80, "Congestion window reduced (CWR)"), (0x40, "ECN echo (ECE)"), (0x20, "Urgent (URG)"),
            (0x10, "Acknowledgment (ACK)"), (0x08, "Push (PSH)"), (0x04, "Reset (RST)"),
            (0x02, "Synchronize (SYN)"), (0x01, "Finish (FIN)"))
IP_BITS = ((4, "Reserved"), (2, "Don't fragment (DF)"), (1, "More fragments (MF)"))


def bits(value, width, names, start, end):
    """One child row per flag, drawn as a bit pattern: ...1.... for the bit that is set."""
    out = []
    for mask, name in names:
        at = width - mask.bit_length()
        on = bool(value & mask)
        out.append((name, "." * at + str(int(on)) + "." * (width - at - 1) + ("  Set" if on else "  Not set"),
                    start, end, []))
    return out


def ones_sum(data):
    if len(data) % 2:
        data += b"\0"
    n = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    while n >> 16:
        n = (n & 0xFFFF) + (n >> 16)
    return n


def checksum_note(pkt, data, pos):
    """Whether an IPv4, TCP or UDP checksum is right. Empty when it can't be checked."""
    if pkt.name == "IP":
        return "correct" if ones_sum(data[pos:pos + pkt.ihl * 4]) == 0xFFFF else "wrong"
    ip = pkt.underlayer
    if pkt.name not in ("TCP", "UDP") or ip is None or ip.name not in ("IP", "IPv6"):
        return ""
    if pkt.name == "UDP" and not pkt.chksum:
        return "not used"
    if ip.name == "IP":
        size = ip.len - ip.ihl * 4
        if ip.frag or ip.flags.MF:
            return ""
        family = socket.AF_INET
    else:
        size, family = ip.plen, socket.AF_INET6
    if size <= 0 or pos + size > len(data):
        return ""  # Cut short, or split into packets later by the network card.
    fake = socket.inet_pton(family, ip.src) + socket.inet_pton(family, ip.dst) + \
        struct.pack(">II", size, 6 if pkt.name == "TCP" else 17)
    return "correct" if ones_sum(fake + data[pos:pos + size]) == 0xFFFF else \
        "wrong, which is normal for packets this Mac sends"


def parse(link, data):
    cls = conf.l2types.num2layer.get(link, Raw)
    try:
        return cls(data)
    except Exception:  # Scapy decoders can fail in any way on damaged data.
        return Raw(data)


RTP_PARTS = (("Version and flags", 0, 1), ("Marker and payload type", 1, 2), ("Sequence number", 2, 4),
             ("Timestamp", 4, 8), ("Source (SSRC)", 8, 12))


def _lines(data, start, end, name):
    """One row per line of a text protocol. Scapy has no decoder for these."""
    kids, pos, first = [], start, ""
    for line in data[start:end].split(b"\r\n"):
        text, stop = "".join(c if c.isprintable() else "." for c in line.decode("utf-8", "replace"))[:600], pos + len(line)
        if pos == start:
            first = text
        elif line:
            header, body = text.partition(":"), text.partition("=")
            is_body = len(body[0]) == 1 and body[1]
            if name not in ("SIP", "RTSP"):
                kids.append(("Line %d" % (len(kids) + 2), text, pos, stop, []))
                pos = stop + 2
                continue
            kids.append((body[0], body[2], pos, stop, []) if is_body else (header[0], header[2].strip(), pos, stop, []))
        pos = stop + 2
    return name, first, start, end, kids[:500]


def _rtp(data, start, end, name):
    b = data[start:end]
    if name == "RTCP":
        return name, "%d bytes" % len(b), start, end, [
            ("Packet type", str(b[1]), start + 1, start + 2, []), ("Sender (SSRC)", "0x" + b[4:8].hex(), start + 4, start + 8, [])]
    values = ("version %d, %d contributing sources" % (b[0] >> 6, b[0] & 15), "%s, type %d" % (
        "marked" if b[1] & 128 else "not marked", b[1] & 127), str(int.from_bytes(b[2:4], "big")),
        str(int.from_bytes(b[4:8], "big")), "0x" + b[8:12].hex())
    kids = [(label, v, start + i, start + j, []) for (label, i, j), v in zip(RTP_PARTS, values)]
    head = 12 + (b[0] & 15) * 4
    if b[0] & 16 and head + 4 <= len(b):
        head += 4 + int.from_bytes(b[head + 2:head + 4], "big") * 4
    if head < len(b):
        kids.append(("Media", "%d bytes" % (len(b) - head), start + head, end, []))
    return name, "%d bytes" % len(b), start, end, kids


def for_packet(p):
    """The tree of a stored packet. It knows about SIP and RTP, which Scapy can't recognize."""
    nodes = build(p.link, p.data)
    if p.proto.lower() in NAMES and p.proto not in TEXT:
        if nodes and nodes[-1][0] == "Data" and nodes[-1][2] is not None:  # Better than no name at all.
            _, _, a, b, _ = nodes[-1]
            nodes[-1] = p.proto, p.info, a, b, [("Contents", "%d bytes" % (b - a), a, b, [])]
        return nodes
    if p.proto not in ("SIP", "RTP", "RTCP") and (p.proto not in TEXT or p.proto == "HTTP"):
        return nodes
    keep = [n for n in nodes if n[2] is not None and n[3] <= p.pay]
    return keep + [_rtp(p.data, p.pay, p.end, p.proto) if p.proto in ("RTP", "RTCP") else _lines(p.data, p.pay, p.end, p.proto)]


def build(link, data):
    pkt, nodes, pos = parse(link, data), [], 0
    while pkt is not None and not isinstance(pkt, NoPayload):
        if pkt.name == "HTTP 1":  # An empty wrapper around the request or response.
            pkt = pkt.payload
            continue
        head = pkt.raw_packet_cache
        known = pos is not None and head is not None and data[pos:pos + len(head)] == head
        end = pos + len(head) if known else None
        name = TITLES.get(pkt.name, pkt.name)
        if isinstance(pkt, (Raw, Padding)):
            raw = bytes(pkt.load)
            nodes.append((name, "%d bytes" % len(raw), pos if known else None, end, []))
        else:
            nodes.append((name, _headline(pkt), pos if known else None, end,
                          _fields(pkt, head if known else None, pos, data=data)))
        pos, pkt = end, pkt.payload
    return nodes


def _headline(pkt):
    get = lambda n: pkt.fields.get(n)
    if get("sport") is not None and get("dport") is not None:
        return "port %s to %s" % (get("sport"), get("dport"))
    if get("src") and get("dst"):
        return "%s to %s" % (get("src"), get("dst"))
    return ""


OPTIONS = {"MSS": "Maximum segment size", "NOP": "Padding", "WScale": "Window scale",
           "SAckOK": "Selective ack permitted", "SAck": "Selective ack", "Timestamp": "Timestamps",
           "EOL": "End of options"}


def _option(v):
    if v is None or v == b"":
        return ""
    return ", ".join(str(x) for x in v) if isinstance(v, tuple) else str(v)


def _positions(pkt, head):
    """Byte range of each field, found by reading the header again. {} if that doesn't add up."""
    spans, rest, total = {}, head, len(head)
    try:
        for f in pkt.fields_desc:
            before = rest
            rest, _ = f.getfield(pkt, rest)
            a, b = (x if isinstance(x, tuple) else (x, 0) for x in (before, rest))
            start = total - len(a[0])
            stop = total - len(b[0]) + (1 if b[1] else 0)
            if stop > start:
                spans[f.name] = (start, stop)
        left = rest[0] if isinstance(rest, tuple) else rest
        return spans if not left else {}
    except Exception:
        return {}


def _fields(pkt, head, base, depth=0, data=None):
    spans = _positions(pkt, head) if head else {}
    out = []
    for f in pkt.fields_desc:
        try:
            val = pkt.getfieldval(f.name)
        except Exception:
            continue
        if val is None or val in ([], b"") or (hasattr(f, "_evalcond") and not f._evalcond(pkt)):
            continue
        start, end = spans.get(f.name, (None, None))
        if start is not None:
            start, end = start + base, end + base
        label = LABELS.get(f.name) or f.name.replace("_", " ").capitalize()
        if pkt.name == "DNS" and f.name == "tc":
            label = "Truncated"
        items = val if isinstance(val, list) else [val]
        nested = [v for v in items if isinstance(v, Packet)]
        if nested and depth < 6:
            kids = [(TITLES.get(v.name, v.name), "", start, end, _fields(v, None, 0, depth + 1)) for v in nested]
            out.append((label, "%d item%s" % (len(kids), "" if len(kids) == 1 else "s"), start, end, kids))
            continue
        try:
            if isinstance(val, bytes):
                text = val.decode("utf-8") if val.isascii() and val.decode().isprintable() else val.hex(" ")
            elif pkt.name == "TCP" and f.name == "flags":
                text = ", ".join(TCP_FLAGS.get(c, c) for c in str(val)) or "none"
            else:
                text = f.i2repr(pkt, val)
        except Exception:
            text = repr(val)
        text = str(text)
        if type(val) is int and text == str(val) and val > 9 and f.name in (
                "chksum", "cksum", "type", "id", "flags"):
            text = "%s (0x%x)" % (text, val)
        kids = []
        if f.name in ("sport", "dport") and type(val) is int and text != str(val):
            text = "%d (%s)" % (val, text)
        elif f.name == "flags" and pkt.name == "TCP":
            kids = bits(int(val), 8, TCP_BITS, start, end)
        elif f.name == "flags" and pkt.name == "IP":
            kids = bits(int(val), 3, IP_BITS, start, end)
            text = text or "none"
        elif f.name == "options" and pkt.name == "TCP":
            kids = [(OPTIONS.get(o[0], str(o[0])), _option(o[1]), start, end, []) for o in val]
            text = "%d item%s" % (len(kids), "" if len(kids) == 1 else "s")
        elif f.name in ("ihl", "dataofs"):
            label, text = "Header length", "%d bytes" % (val * 4)
        elif f.name == "chksum" and data is not None and start is not None:
            try:
                note = checksum_note(pkt, data, base)
            except Exception:
                note = ""
            text += " (%s)" % note if note else ""
        out.append((label, text[:600] + ("…" if len(text) > 600 else ""), start, end, kids))
    return out
