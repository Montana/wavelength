"""Fast packet summaries for the table. Runs on every packet, so it only reads what a row needs.

The full field tree comes from Scapy (see tree.py) and is built for one packet at a time.
"""
import functools
import socket
import struct

from . import protocols

ERRORS = (IndexError, struct.error, ValueError, OSError, OverflowError)
u16 = lambda b, i: (b[i] << 8) | b[i + 1]
u32 = lambda b, i: struct.unpack_from(">I", b, i)[0]

ETHERTYPES = {0x88CC: "LLDP", 0x888E: "EAPOL", 0x8809: "LACP", 0x0842: "WOL", 0x88F7: "PTP"}
IGMP = {0x11: "Query", 0x12: "Join", 0x16: "Join", 0x17: "Leave", 0x22: "Report"}
OSPF = {1: "Hello", 2: "Database", 3: "Link state request", 4: "Link state update", 5: "Link state acknowledgment"}
PIM = {0: "Hello", 1: "Register", 2: "Register stop", 3: "Join or prune", 4: "Bootstrap", 5: "Assert"}
IPPROTO = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH",
           58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
             33: "SRV", 47: "NSEC", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
RCODES = {0: "no error", 1: "format error", 2: "server failure", 3: "no such name",
          4: "not implemented", 5: "refused"}
ICMP4 = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request",
         11: "Time exceeded", 12: "Parameter problem"}
ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded",
         4: "Parameter problem", 128: "Echo request", 129: "Echo reply",
         130: "Listener query", 131: "Listener report", 133: "Router solicitation",
         134: "Router advertisement", 135: "Neighbor solicitation",
         136: "Neighbor advertisement", 143: "Listener report v2"}
FLAGS = ((2, "SYN"), (1, "FIN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"),
         (64, "ECE"), (128, "CWR"))
TLS_RECORDS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data"}
TLS_HANDSHAKE = {0: "Hello request", 1: "Client hello", 2: "Server hello", 4: "Session ticket",
                 8: "Encrypted extensions", 11: "Certificate", 12: "Server key exchange",
                 13: "Certificate request", 14: "Server hello done", 15: "Certificate verify",
                 16: "Client key exchange", 20: "Finished"}
DHCP_TYPES = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "Ack", 6: "Nak",
              7: "Release", 8: "Inform"}
HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
               b"CONNECT ", b"TRACE ", b"HTTP/1.", b"NOTIFY ", b"M-SEARCH ")
SIP_STARTS = (b"SIP/2.0 ", b"INVITE ", b"ACK ", b"BYE ", b"CANCEL ", b"REGISTER ", b"OPTIONS ", b"PRACK ",
              b"SUBSCRIBE ", b"NOTIFY ", b"PUBLISH ", b"INFO ", b"REFER ", b"MESSAGE ", b"UPDATE ")
PROTOCOLS = {"ethernet", "vlan", "arp", "ipv4", "ipv6", "tcp", "udp", "icmp", "icmpv6", "igmp",
             "dns", "mdns", "llmnr", "dhcp", "tls", "http", "ssdp", "quic", "ntp", "ssh", "stun",
             "gre", "esp", "ah", "sctp", "ospf", "lldp", "eapol", "loopback", "sip", "rtp", "rtcp"} | protocols.NAMES


# The same addresses come back in packet after packet, so their text is remembered.
@functools.lru_cache(20_000)
def _address(raw):
    if len(raw) == 6:
        return raw.hex(":")
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def _text(b, i, n):
    raw = bytes(b[i:i + n])
    if len(raw) < n:
        raise IndexError
    return _address(raw)


def ip4(b, i):
    return _text(b, i, 4)


def ip6(b, i):
    return _text(b, i, 16)


def mac(b, i):
    return _text(b, i, 6)


@functools.lru_cache(256)
def flag_names(flags):
    return ", ".join(name for m, name in FLAGS if flags & m) or "No flags"


@functools.lru_cache(5000)
def together(protos):
    """One tuple for all packets with the same layers."""
    return protos


def printable(raw, limit=400):
    s = "".join(c if c.isprintable() else "." for c in raw[:limit].decode("utf-8", "replace"))
    return s + ("…" if len(raw) > limit else "")


class Dissection:
    __slots__ = ("b", "protos", "proto", "src", "dst", "sport", "dport", "smac", "dmac", "flags",
                 "seq", "ack", "info", "pay", "end", "names", "host")

    def __init__(self, data):
        self.b, self.protos, self.proto = data, [], "Unknown"
        self.src = self.dst = self.smac = self.dmac = self.info = self.host = ""
        self.sport = self.dport = self.flags = self.seq = self.ack = 0
        self.pay = self.end = len(data)
        self.names = []  # (address, name) pairs learned from DNS answers

    def layer(self, name):
        self.proto = name
        self.protos.append(name.lower())


def dissect(link, data):
    d = Dissection(data)
    try:
        if link == 1:
            _ethernet(d)
        elif link in (0, 108):
            d.layer("Loopback")
            _ip(d, 4)
        elif link in (12, 14, 101, 228, 229):
            _ip(d, 0)
        elif link == 113:
            _ethertype(d, u16(data, 14), 16)
        elif link == 276:
            _ethertype(d, u16(data, 0), 20)
        else:
            d.info = "Link type %d is not decoded" % link
    except ERRORS:
        d.info = (d.info + " [cut short or malformed]").strip()
    return d


def _ethernet(d):
    b = d.b
    d.dmac, d.smac, et = mac(b, 0), mac(b, 6), u16(b, 12)
    d.src, d.dst = d.smac, d.dmac
    d.layer("Ethernet")
    if et < 1536:
        d.info = "802.3 frame, %d bytes" % et
        if b[14:17] == b"\x42\x42\x03":
            d.layer("STP")
            d.info = {0: "Bridge settings", 2: "Bridge settings", 0x80: "Topology change"}.get(b[20], "Type %d" % b[20])
        elif b[14:22] == b"\xaa\xaa\x03\0\0\x0c\x20\0":
            d.layer("CDP")
            d.info = "A network switch describes itself"
    else:
        _ethertype(d, et, 14)


def _ethertype(d, et, i):
    for _ in range(4):
        if et not in (0x8100, 0x88A8, 0x9100, 0x9200):
            break
        et = u16(d.b, i + 2)
        d.layer("VLAN")
        i += 4
    if et in (0x0800, 0x86DD):
        _ip(d, i)
    elif et == 0x0806:
        _arp(d, i)
    elif et in (0x8847, 0x8848):
        d.layer("MPLS")
        d.info = "Label %d" % (u32(d.b, i) >> 12)
        while not d.b[i + 2] & 1:  # The last label is marked.
            i += 4
        if d.b[i + 4] >> 4 in (4, 6):
            _ip(d, i + 4)
    elif et == 0x8864:
        d.layer("PPPoE")
        kind = u16(d.b, i + 6)
        d.info = "PPP protocol 0x%04x" % kind
        if kind in (0x21, 0x57):
            _ip(d, i + 8)
    else:
        d.info = "EtherType 0x%04x" % et
        if et in ETHERTYPES:
            d.layer(ETHERTYPES[et])


def _arp(d, i):
    b = d.b
    d.layer("ARP")
    if b[i + 4] != 6 or b[i + 5] != 4:
        u16(b, i + 6)
        d.info = "For addresses that are not Ethernet and IPv4"
        return
    d.src, d.dst = ip4(b, i + 14), ip4(b, i + 24)
    d.info = "%s is at %s" % (d.src, mac(b, i + 8)) if u16(b, i + 6) == 2 else \
        "Who has %s? Tell %s" % (d.dst, d.src)


def _ip(d, i):
    v = d.b[i] >> 4
    if v == 4:
        _ipv4(d, i)
    elif v == 6:
        _ipv6(d, i, 0)
    else:
        d.info = "Unknown IP version %d" % v


def _ipv4(d, i):
    b = d.b
    hl, total = (b[i] & 15) * 4, u16(b, i + 2)
    if hl < 20:
        raise ValueError
    proto, off = b[i + 9], (u16(b, i + 6) & 0x1FFF) * 8
    d.src, d.dst = ip4(b, i + 12), ip4(b, i + 16)
    # Total length is 0 when the network card splits large sends itself.
    d.end = min(len(b), i + total) if total >= hl else len(b)
    d.layer("IPv4")
    if off:
        d.info = "Fragment of %s, offset %d" % (IPPROTO.get(proto, proto), off)
    else:
        _transport(d, proto, i + hl, 0)


def _ipv6(d, i, depth):
    b = d.b
    plen, nxt = u16(b, i + 4), b[i + 6]
    d.src, d.dst = ip6(b, i + 8), ip6(b, i + 24)
    d.end = min(len(b), i + 40 + plen) if plen else len(b)
    d.layer("IPv6")
    i += 40
    for _ in range(8):
        if nxt in (0, 43, 60):
            nxt, i = b[i], i + (b[i + 1] + 1) * 8
        elif nxt == 44:
            off, nxt = u16(b, i + 2) & 0xFFF8, b[i]
            i += 8
            if off:
                d.info = "IPv6 fragment, offset %d" % off
                return
        else:
            break
    if nxt == 59:
        d.info = "No next header"
    else:
        _transport(d, nxt, i, depth)


def _transport(d, proto, i, depth):
    if proto == 6:
        _tcp(d, i)
    elif proto == 17:
        _udp(d, i)
    elif proto in (1, 58):
        _icmp(d, i, proto)
    elif proto == 41 and depth < 2:
        _ipv6(d, i, depth + 1)
    else:
        d.info = "IP protocol %d" % proto
        if proto in IPPROTO:
            d.layer(IPPROTO[proto])
        b = d.b
        if proto == 4 and depth < 2:
            _ip(d, i)
        elif proto == 47 and not u16(b, i) & 0x4007 and u16(b, i + 2) in (0x0800, 0x86DD):  # A tunnel. Show what is inside.
            _ip(d, i + 4 + 4 * sum(b[i] >> k & 1 for k in (7, 5, 4)))
        elif proto in (2, 89, 103, 112) and i < d.end:
            d.info = {2: IGMP.get(b[i]), 89: OSPF.get(b[i + 1]), 103: PIM.get(b[i] & 15), 112: "Router %d, priority %d" % (b[i + 1], b[i + 2])}[proto] or d.info


def _tcp(d, i):
    b = d.b
    sport, dport, d.seq, d.ack = struct.unpack_from(">HHII", b, i)
    hl, flags = (b[i + 12] >> 4) * 4, b[i + 13]
    if hl < 20:
        raise ValueError
    d.sport, d.dport, d.flags = sport, dport, flags
    d.pay = min(i + hl, d.end)
    n = d.end - d.pay
    d.layer("TCP")
    d.info = "%s seq %d" % (flag_names(flags), d.seq) + \
        (" ack %d" % d.ack if flags & 16 else "") + (" %d bytes" % n if n else "")
    if n:
        _app(d, _tcp_app)


def _udp(d, i):
    d.sport, d.dport, n, _ = struct.unpack_from(">HHHH", d.b, i)
    if n >= 8:
        d.end = min(d.end, i + n)
    d.pay = min(i + 8, d.end)
    d.layer("UDP")
    d.info = "%d bytes" % (d.end - d.pay)
    if d.end > d.pay:
        _app(d, _udp_app)


def _app(d, fn):
    """Application decoders guess from ports and content, so a failure is not an error."""
    try:
        fn(d, d.pay)
    except Exception:  # Whatever a packet does, the capture must go on.
        pass


def _tcp_app(d, i):
    b = d.b
    head = b[i:i + 10]
    if head[0] in TLS_RECORDS and len(head) > 4 and head[1] == 3 and head[2] < 5:
        _tls(d, i)
    elif b[i:i + 10].startswith(SIP_STARTS) and _sip(d, i):
        pass
    elif b"RTSP/1." in b[i:i + 300] and (text := protocols.rtsp(b, i, d.end)):
        d.layer("RTSP")
        d.info = text
    elif head.startswith(HTTP_STARTS):
        _http(d, i, "HTTP")
    elif b[i:i + 16] == b"PRI * HTTP/2.0\r\n":
        d.layer("HTTP")
        d.info = "HTTP/2 without encryption"
    elif head.startswith(b"SSH-"):
        d.layer("SSH")
        d.info = printable(b[i:d.end].split(b"\n")[0].strip())
    elif 53 in (d.sport, d.dport) and d.end - i > 14:
        _dns(d, i + 2, "DNS")
    else:
        _other(d, i, protocols.TCP)


QUIC_VERSIONS = {1, 0x6B3343CF}


def _udp_app(d, i):
    b, ports = d.b, (d.sport, d.dport)
    if b[i:i + 10].startswith(SIP_STARTS) and _sip(d, i):
        pass
    elif 53 in ports:
        _dns(d, i, "DNS")
    elif 5353 in ports:
        _dns(d, i, "mDNS")
    elif 5355 in ports:
        _dns(d, i, "LLMNR")
    elif 67 in ports or 68 in ports:
        _dhcp(d, i)
    elif 1900 in ports and b[i:i + 10].startswith(HTTP_STARTS):
        _http(d, i, "SSDP")
    elif 123 in ports and d.end - i >= (12 if b[i] & 7 > 5 else 48):
        d.layer("NTP")
        d.info = {3: "Client", 4: "Server", 5: "Broadcast", 6: "Control", 7: "Private"}.get(b[i] & 7, "Mode %d" % (b[i] & 7)) + \
            ", version %d" % ((b[i] >> 3) & 7)
    elif d.end - i >= 20 and b[i] < 4 and u32(b, i + 4) == 0x2112A442:
        d.layer("STUN")
        d.info = {0x001: "Binding request", 0x101: "Binding response"}.get(
            u16(b, i), "Message 0x%04x" % u16(b, i))
    elif 443 in ports and b[i] & 0x40 or b[i] & 0x80 and d.end - i > 20 and b[i + 5] <= 20 and u32(b, i + 1) in QUIC_VERSIONS and any(b[i + 5:i + 7]):
        d.layer("QUIC")
        kind = ("Initial", "0-RTT", "Handshake", "Retry")[(b[i] >> 4) & 3] if b[i] & 0x80 else "Protected data"
        d.info = "%s, %d bytes" % (kind, d.end - i)
    else:
        _other(d, i, protocols.UDP)


def _other(d, i, table):
    got = protocols.find(table, d.sport, d.dport, d.b, i, d.end)
    if got:
        d.layer(got[0])
        d.info = got[1]


def _sip(d, i):
    line = d.b[i:min(d.end, i + 2000)].split(b"\r\n", 1)[0]
    if not line.startswith(b"SIP/2.0 ") and not line.endswith(b" SIP/2.0"):
        return False  # HTTP and others share some of the method names.
    d.layer("SIP")
    d.info = printable(line)
    return True


def _tls(d, i):
    b, notes = d.b, []
    while i + 5 <= d.end and b[i] in TLS_RECORDS and b[i + 1] == 3:
        kind, n = TLS_RECORDS[b[i]], u16(b, i + 3)
        if b[i] == 22 and i + 9 <= d.end and b[i + 5] in TLS_HANDSHAKE and b[i + 6] == 0:
            kind = TLS_HANDSHAKE[b[i + 5]]
        if kind == "Client hello":
            try:
                _server_name(d, i + 9, min(d.end, i + 5 + n))
            except ERRORS:
                pass  # The hello can continue in the next segment.
        notes.append(kind)
        i += 5 + n
    d.layer("TLS")
    d.info = ", ".join(dict.fromkeys(notes)) + (" for " + d.host if d.host else "")


def _server_name(d, i, end):
    b = d.b
    i += 34                      # version and random
    i += 1 + b[i]                # session ID
    i += 2 + u16(b, i)           # cipher suites
    i += 1 + b[i] + 2            # compression methods, length of extensions
    while i + 4 <= end:
        kind, n = u16(b, i), u16(b, i + 2)
        if kind == 0 and n > 5:
            stop = i + 9 + u16(b, i + 7)
            if stop <= end:
                d.host = printable(b[i + 9:stop])
            return
        i += 4 + n


def _http(d, i, name):
    lines = d.b[i:d.end].split(b"\r\n\r\n")[0].split(b"\r\n")
    d.layer(name)
    d.info = printable(lines[0])
    for line in lines[1:]:
        if name == "HTTP" and line[:5].lower() == b"host:":
            d.host = printable(line[5:].strip()).split(":")[0]


def _dns_name(b, i, base, end):
    parts, after, hops = [], None, 0
    while True:
        if i >= end:
            raise IndexError
        n = b[i]
        if n >= 0xC0:
            after = after or i + 2
            i, hops = base + (u16(b, i) & 0x3FFF), hops + 1
            if hops > 20:
                raise ValueError
        elif n == 0:
            return ".".join(parts) or ".", after or i + 1
        else:
            parts.append(printable(b[i + 1:i + 1 + n]))
            i += 1 + n
            if len(parts) > 128:
                raise ValueError


def _dns(d, i, name):
    b, base, end = d.b, i, d.end
    _, fl, qd, an = struct.unpack_from(">HHHH", b, i)
    if qd > 64 or an > 512:
        raise ValueError
    i, asked, answers = i + 12, [], []
    for _ in range(qd):
        q, i = _dns_name(b, i, base, end)
        t = u16(b, i)
        asked.append((q, DNS_TYPES.get(t, "type %d" % t)))
        i += 4
    try:
        for _ in range(an):
            owner, i = _dns_name(b, i, base, end)
            t, n = u16(b, i), u16(b, i + 8)
            i += 10
            if i + n > end:
                break
            if (t, n) in ((1, 4), (28, 16)):
                val = ip4(b, i) if t == 1 else ip6(b, i)
                d.names.append((val, asked[0][0] if asked else owner))
            elif t in (2, 5, 12):
                val = _dns_name(b, i, base, end)[0]
            else:
                val = DNS_TYPES.get(t, "type %d" % t) + " record"
            answers.append(val)
            i += n
    except ERRORS:
        pass
    d.layer(name)
    what = " %s %s" % (asked[0][1], asked[0][0]) if asked else ""
    if fl >> 15:
        d.info = "Response%s: %s" % (what, ", ".join(answers[:4]) or RCODES.get(fl & 15, "code %d" % (fl & 15)))
    else:
        d.info = "Query" + what


def _dhcp(d, i):
    b = d.b
    if u32(b, i + 236) != 0x63825363:
        raise ValueError
    who, kind, j = mac(b, i + 28), "Message", i + 240
    while j + 2 < d.end and b[j] != 255:
        if b[j] == 0:
            j += 1
            continue
        if b[j] == 53:
            kind = DHCP_TYPES.get(b[j + 2], kind)
        j += 2 + b[j + 1]
    d.layer("DHCP")
    d.info = "%s from %s" % (kind, who)


def _icmp(d, i, proto):
    b = d.b
    t = b[i]
    d.layer("ICMP" if proto == 1 else "ICMPv6")
    d.info = (ICMP4 if proto == 1 else ICMP6).get(t, "Type %d" % t)
    if t in ((0, 8) if proto == 1 else (128, 129)):
        d.info += " id %d seq %d" % (u16(b, i + 4), u16(b, i + 6))
    elif proto == 58 and t in (135, 136):
        d.info += " for " + ip6(b, i + 8)
