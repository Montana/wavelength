"""The filter language used by the packet table.

    443
    192.168.1.20 and udp
    tcp and port 443 and not ip 10.0.0.0/8
    (dns or mdns) and text "example"
    out and size > 1000 and process Safari

The common tcpdump (BPF) forms work too:

    host 10.0.0.5 && tcp dst port 443
    src net 10.0.0.0/8 and !(udp portrange 5000-6000)
    ether host 02:00:00:00:00:01 or ip6

Addresses can also be matched by custom name, country or network owner:

    name printer or country US or owner "google"
"""
import ipaddress
import operator
import re

from .decode import PROTOCOLS
from .geo import GEO
from .names import BOOK

TOKEN = re.compile(r'\s*(?:([()])|(>=|<=|!=|[<>=!])|"((?:[^"\\]|\\.)*)"|([^\s()<>=!"]+))')
FLAG_BITS = {"fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "urg": 32}
OPS = {">": operator.gt, "<": operator.lt, ">=": operator.ge, "<=": operator.le,
       "=": operator.eq, "!=": operator.ne}

ENDS = ("", ")", "and", "&&", "or", "||", "not", "!")


class FilterError(Exception):
    pass


def quote(text):
    """Write any text as one filter value."""
    return '"%s"' % re.sub(r'(["\\])', r"\\\1", text)


def compile_filter(text, stored=True):
    """Return a function packet -> bool, or None when the filter is empty.

    stored=False is for packets that are not stored yet, which have no connection or call number.
    """
    if len(text) > 2000:
        raise FilterError("The filter is too long.")
    toks, i, text = [], 0, text.strip()
    while i < len(text):
        m = TOKEN.match(text, i)
        if not m:
            raise FilterError("Can't read the filter from here: " + text[i:i + 20])
        if m[3] is not None:
            toks.append(("str", re.sub(r"\\(.)", r"\1", m[3])))
        else:
            toks.append(("sym", m[1] or m[2]) if m[1] or m[2] else ("word", m[4]))
        i = m.end()
    if not toks:
        return None
    p = _Parser(toks, stored)
    try:
        fn = p.either()
    except RecursionError:
        raise FilterError("The filter is nested too deeply.")
    if p.i < len(toks):
        raise FilterError("Unexpected “%s”." % toks[p.i][1])
    return fn


class _Parser:
    def __init__(self, toks, stored):
        self.t, self.i, self.stored = toks, 0, stored

    def peek(self):
        kind, v = self.t[self.i] if self.i < len(self.t) else ("end", "")
        return v.lower() if kind == "word" else (v if kind == "sym" else None if kind == "str" else "")

    def take(self, what):
        if self.i >= len(self.t) or self.t[self.i][0] == "sym":
            raise FilterError("Expected %s." % what)
        self.i += 1
        return self.t[self.i - 1][1]

    def either(self):
        a = self.both()
        while self.peek() in ("or", "||"):
            self.i += 1
            a = (lambda x, y: lambda p: x(p) or y(p))(a, self.both())
        return a

    def both(self):
        a = self.unary()
        while self.peek() not in ("", "or", "||", ")"):
            if self.peek() in ("and", "&&"):
                self.i += 1
            a = (lambda x, y: lambda p: x(p) and y(p))(a, self.unary())
        return a

    def unary(self):
        w = self.peek()
        if w in ("not", "!"):
            self.i += 1
            x = self.unary()
            return lambda p: not x(p)
        if w == "(":
            self.i += 1
            x = self.either()
            if self.peek() != ")":
                raise FilterError("A closing parenthesis is missing.")
            self.i += 1
            return x
        if w is None:
            raise FilterError('To search packet contents, write: text "%s"' % self.t[self.i][1])
        return self.term(self.take("a condition").lower())

    def term(self, w):
        nxt = self.peek()
        if w == "ip6":
            w = "ipv6"
        elif w == "ip" and (nxt in ENDS or nxt in PROTOCOLS or nxt in ("host", "net", "src", "dst", "port", "portrange")):
            w = "ipv4"  # A lone "ip" is the protocol. Before an address it is a condition on it.
        elif w in ("src", "dst") and nxt in ("host", "net", "port", "portrange"):
            self.i += 1
            if nxt.startswith("port"):
                w = "sport" if w == "src" else "dport"
        elif w == "ether" and nxt == "host":
            self.i += 1
            w = "mac"
        elif w == "net" or w == "host" and re.fullmatch(r"[\d.]+(/\d+)?|[\da-f:.]*:[\da-f:./]*", nxt or ""):
            w = "ip"
        elif w == "portrange":
            w = "port"
        elif w in ("less", "greater"):
            n = self.number("a size in bytes")
            return (lambda p: p.length <= n) if w == "less" else (lambda p: p.length >= n)
        if w in PROTOCOLS:
            return lambda p: w in p.protos
        if w in ("in", "out", "pass"):
            return lambda p: p.dir == w
        if w in ("ip", "src", "dst"):
            return self.address(w)
        if w in ("port", "sport", "dport"):
            return self.port(w)
        if w == "mac":
            v = self.take("a MAC address").lower().replace("-", ":")
            return lambda p: p.smac == v or p.dmac == v
        if w == "size":
            op = self.op(">=")
            n = self.number("a size in bytes")
            return lambda p: op(p.length, n)
        if w in ("conn", "call"):
            if not self.stored:
                raise FilterError("“%s” can't be used here, because numbers are given out after a packet is stored." % w)
            n = self.number("a %s number" % ("connection" if w == "conn" else w))
            if w == "call":
                return lambda p: p.call == n
            return lambda p: p.conn is not None and p.conn.id == n
        if w == "name":
            v = self.take("a custom name").lower()
            return lambda p: v in BOOK.of(p.src).lower() or v in BOOK.of(p.dst).lower() or \
                v in BOOK.of(p.smac).lower() or v in BOOK.of(p.dmac).lower()
        if w == "country":
            v = self.take("a country name or two-letter code").lower()
            here = (lambda g: g.code.lower() == v) if len(v) == 2 else (lambda g: v in g.country.lower())
            return lambda p: here(GEO.find(p.src)) or here(GEO.find(p.dst))
        if w == "owner":
            v = self.take("a network owner").lower()
            here = (lambda g: g.asn == int(v[2:])) if re.fullmatch(r"as\d+", v, re.A) else (lambda g: v in g.owner.lower())
            return lambda p: here(GEO.find(p.src)) or here(GEO.find(p.dst))
        if w == "flag":
            f = self.take("a TCP flag").lower()
            if f not in FLAG_BITS:
                raise FilterError("TCP flags are " + ", ".join(FLAG_BITS) + ".")
            bit = FLAG_BITS[f]
            return lambda p: bool(p.flags & bit)
        if w == "text":
            t = self.take("text to look for").lower()
            v = t.encode()
            return lambda p: v in p.data.lower() or t in p.info.lower()
        if w == "hex":
            try:
                h = bytes.fromhex(self.take("hex bytes"))
            except ValueError:
                raise FilterError('Write hex bytes in quotes, for example: hex "16 03 01"')
            return lambda p: h in p.data
        if w == "process":
            v = self.take("a process name").lower()
            return lambda p: p.conn is not None and v in p.conn.process.lower()
        if w == "host":
            v = self.take("a host name").lower()
            return lambda p: p.conn is not None and v in p.conn.host.lower()
        if re.fullmatch(r"\d+(-\d+)?", w, re.A) or re.fullmatch(r"[\da-f:.]+(/\d+)?", w) and re.search("[:.]", w):
            self.i -= 1  # A bare number is a port and a bare address is an IP.
            return self.address("ip") if re.search("[:.]", w) else self.port("port")
        raise FilterError("“%s” is not a filter word. Hover over the filter box for examples." % w)

    def op(self, default):
        if self.peek() in OPS:
            self.i += 1
            return OPS[self.t[self.i - 1][1]]
        return OPS[default]

    def number(self, what):
        v = self.take(what)
        if not v.isascii() or not v.isdigit():
            raise FilterError("Expected %s, not “%s”." % (what, v))
        return int(v)

    def address(self, w):
        v = self.take("an IP address")
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise FilterError("“%s” is not an IP address or a range such as 10.0.0.0/8." % v)
        if net.num_addresses == 1:
            s = str(net.network_address)
            hit = lambda a: a == s
        else:
            seen = {}

            def hit(a):
                r = seen.get(a)
                if r is None:
                    try:
                        r = ipaddress.ip_address(a) in net
                    except ValueError:
                        r = False
                    if len(seen) > 20000:
                        seen.clear()
                    seen[a] = r
                return r
        if w == "src":
            return lambda p: hit(p.src)
        if w == "dst":
            return lambda p: hit(p.dst)
        return lambda p: hit(p.src) or hit(p.dst)

    def port(self, w):
        v = self.take("a port")
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", v, re.A)
        if not m:
            raise FilterError("“%s” is not a port or a range such as 8000-8100." % v)
        lo = int(m[1])
        hi = int(m[2] or lo)
        if w == "sport":
            return lambda p: p.has_ports and lo <= p.sport <= hi
        if w == "dport":
            return lambda p: p.has_ports and lo <= p.dport <= hi
        return lambda p: p.has_ports and (lo <= p.sport <= hi or lo <= p.dport <= hi)
