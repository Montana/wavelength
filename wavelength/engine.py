"""Packet buffer and connections. Knows nothing about the GUI."""
import collections
import ipaddress
import re
import subprocess
import threading

from .decode import dissect, together
from .gate import allows
from .quic import Opening
from .stats import Stats
from .streams import reassemble
from .voip import Voip

MAX_PACKETS = 100_000
TRIM = 5_000
MAX_CONNS = 5_000
PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]


class Packet:
    __slots__ = ("no", "ts", "link", "data", "length", "src", "dst", "sport", "dport", "proto",
                 "protos", "smac", "dmac", "flags", "seq", "ack", "info", "pay", "end", "dir",
                 "conn", "has_ports", "call")


class Conn:
    __slots__ = ("id", "proto", "local", "lport", "remote", "rport", "in_p", "in_b", "out_p",
                 "out_b", "first", "last", "process", "pid", "host", "state", "app", "dir")

    def row(self):
        return {k: getattr(self, k) for k in self.__slots__}


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in PRIVATE if n.version == a.version)


def local_addresses():
    try:
        out = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return set(re.findall(r"\binet6? ([0-9a-fA-F.:]+)", out))


class Engine:
    def __init__(self):
        self.lock = threading.RLock()
        self.epoch = 0  # Goes up each time the buffer is replaced.
        self.local = set()
        self.limit = 0  # Packets to keep. 0 stands for MAX_PACKETS.
        self.on_live_packet = None  # Called with each stored live packet, on the decode thread.
        self.on_program = None  # Called with (program, connection), on the process thread.
        self.on_retire = None  # Called with each connection that leaves the table, with the lock held.
        self.gate = None  # Capture rules (see gate.py). They apply to live packets only.
        self.reset("empty")

    # ---- buffer ----
    def reset(self, source):
        with self.lock:
            self.epoch += 1
            self.source = source
            self.packets, self.next_no = [], 1
            self.conns, self.next_conn = collections.OrderedDict(), 1
            self.past = {}  # Totals of connections that left the table: {(program, host, remote address): [received, sent, connections]}.
            self.names, self.private = {}, {}
            self.stats, self.voip = Stats(source == "live"), Voip()
            self.ignored, self.procs, self.openings, self.unowned = 0, {}, collections.OrderedDict(), False

    def ingest(self, ts, link, data, length, live):
        d = dissect(link, data)
        p = Packet()
        p.ts, p.link, p.data, p.length = ts, link, data, length
        p.src, p.dst, p.sport, p.dport, p.proto, p.smac, p.dmac = d.src, d.dst, d.sport, d.dport, d.proto, d.smac, d.dmac
        p.flags, p.seq, p.ack, p.info, p.pay, p.end = d.flags, d.seq, d.ack, d.info, d.pay, d.end
        p.protos = together(tuple(d.protos))
        p.has_ports = "tcp" in p.protos or "udp" in p.protos
        with self.lock:
            p.no = self.next_no
            for ip, name in d.names:
                if len(self.names) < 20000:
                    self.names[ip] = name
            p.dir = self._direction(p, live)
            p.conn, p.call = None, 0
            self.voip.classify(p)
            if p.proto == "QUIC" and data[p.pay] & 128:
                d.host = self._quic_host(p) or d.host
            is_ip = "ipv4" in p.protos or "ipv6" in p.protos
            active = self.gate.active if live and self.gate else None
            if active:
                p.conn = self._preview(p, d.host) if is_ip else None
                if not allows(active, p):
                    self.ignored += 1
                    return
            c = self._conn(p) if is_ip else None
            p.conn = c
            if c and d.host:
                c.host = d.host
            self.next_no += 1
            self.voip.track(p)
            self._count(p, c)
            self.packets.append(p)
            if len(self.packets) > (self.limit or MAX_PACKETS) + TRIM:
                del self.packets[:max(TRIM, len(self.packets) - (self.limit or MAX_PACKETS))]
        if live and self.on_live_packet:
            self.on_live_packet(p)

    def _direction(self, p, live):
        if live and self.local:
            a, b = p.src in self.local, p.dst in self.local
        else:
            a, b = self._is_private(p.src), self._is_private(p.dst)
            if a and b:
                return "pass"
        return "out" if a else "in" if b else "pass"

    def _is_private(self, ip):
        r = self.private.get(ip)
        if r is None:
            if len(self.private) > 50000:
                self.private.clear()
            r = self.private[ip] = is_private(ip)
        return r

    @staticmethod
    def _key(p):
        kind = "TCP" if "tcp" in p.protos else "UDP" if "udp" in p.protos else p.proto
        a, b = (p.src, p.sport), (p.dst, p.dport)
        return (kind, a, b) if a <= b else (kind, b, a)

    def _quic_host(self, p):
        """The website name, once enough of the first packets have arrived."""
        key = self._key(p)
        o = self.openings.get(key)
        if o is None:
            if len(self.openings) >= 1000:
                self.openings.popitem(last=False)
            o = self.openings[key] = Opening()
        if o.done or o.seen > 20:
            return ""
        o.feed("out" if (p.src, p.sport) <= (p.dst, p.dport) else "in", p.data[p.pay:p.end])
        return o.host

    def _preview(self, p, host):
        """The connection a packet belongs to, or a stand-in, so capture rules can use program and host names."""
        key = self._key(p)
        c = self.conns.get(key)
        if c is None:
            c = self._new_conn(p, key[0])
            c.process, c.pid = self._owner(c, self.procs)
        if host:
            c.host = host
        return c

    def _new_conn(self, p, kind):
        c = Conn()
        c.id, c.proto, c.app, c.dir = 0, kind, "", p.dir
        if p.dir == "in":
            c.local, c.lport, c.remote, c.rport = p.dst, p.dport, p.src, p.sport
        else:
            c.local, c.lport, c.remote, c.rport = p.src, p.sport, p.dst, p.dport
        c.in_p = c.in_b = c.out_p = c.out_b = 0
        c.first = c.last = p.ts
        c.process, c.pid, c.host = "", 0, self.names.get(c.remote, "")
        c.state = "open" if kind == "TCP" else ""
        return c

    def _conn(self, p):
        key = self._key(p)
        c = self.conns.get(key)
        tcp = key[0] == "TCP"
        syn = tcp and p.flags & 0x12 == 2
        if c is None or (syn and c.state in ("closed", "reset")):
            if len(self.conns) >= MAX_CONNS:
                for _ in range(MAX_CONNS // 10):
                    self._retire(self.conns.popitem(last=False)[1])
            if c:  # The same ports are used again, so this one leaves the table.
                self._retire(c)
            c = self._new_conn(p, key[0])
            c.id, self.next_conn = self.next_conn, self.next_conn + 1
            self.conns[key] = c
            self.unowned = True
        self.conns.move_to_end(key)
        if tcp:
            if p.flags & 4:
                c.state = "reset"
            elif p.flags & 1:
                c.state = "closed" if c.state in ("closing", "closed") else "closing"
            elif syn:
                c.state = "opening"
            elif c.state == "opening" and p.flags & 16:
                c.state = "open"
        if p.proto not in ("TCP", "UDP", c.proto):
            c.app = p.proto
        return c

    def _retire(self, c):
        self.stats.retire(c)
        if self.on_retire:
            self.on_retire(c)
        key = c.process, c.host, c.remote
        if c.dir != "pass" and (key in self.past or len(self.past) < 20_000):
            t = self.past.setdefault(key, [0, 0, 0])
            t[0], t[1], t[2] = t[0] + c.in_b, t[1] + c.out_b, t[2] + 1

    def _count(self, p, c):
        if c:
            c.last = max(c.last, p.ts)
            if (p.src, p.sport) == (c.local, c.lport):
                c.out_p, c.out_b = c.out_p + 1, c.out_b + p.length
            else:
                c.in_p, c.in_b = c.in_p + 1, c.in_b + p.length
        self.stats.count(p, c)
        if p.smac:
            self.stats.device(p, self._is_private(p.src))

    # ---- reading ----
    def snapshot(self, since=0):
        with self.lock:
            if not self.packets:
                return []
            return self.packets[max(0, since + 1 - self.packets[0].no):]

    def get(self, no):
        with self.lock:
            if self.packets:
                i = no - self.packets[0].no
                if 0 <= i < len(self.packets):
                    return self.packets[i]
        return None

    def timeline(self, live):
        with self.lock:
            stats, pk = self.stats, () if live else list(self.packets)
            if live:
                return stats.recent()
        return stats.whole(pk)

    def conn_rows(self):
        with self.lock:
            for c in self.conns.values():
                if not c.host:
                    c.host = self.names.get(c.remote, "")
            return [c.row() for c in self.conns.values()]

    def call_rows(self):
        with self.lock:
            return self.voip.rows()

    def protocol_totals(self):
        with self.lock:
            return self.stats.by_protocol()

    # ---- processes ----
    def set_processes(self, table):
        fresh = {}
        with self.lock:
            if self.source != "live":  # A file was opened just after a capture.
                return
            self.procs, self.unowned = table, False
            for c in self.conns.values():
                if not c.process:
                    c.process, c.pid = self._owner(c, table)
                    if c.process:
                        fresh.setdefault(c.process, c)
        for name, c in fresh.items():
            if self.on_program:
                self.on_program(name, c, lambda c=c: next((p for p in reversed(self.snapshot()) if p.conn is c), None))

    @staticmethod
    def _owner(c, table):
        return table.get((c.proto, c.lport, c.remote, c.rport)) or table.get((c.proto, c.lport)) or ("", 0)

    # ---- streams ----
    def stream(self, conn_id, limit=2_000_000):
        pk = [p for p in self.snapshot() if p.conn and p.conn.id == conn_id]
        if not pk:
            return None
        c = pk[0].conn
        chunks, cut = reassemble(pk, (c.local, c.lport), limit)
        return c.row(), chunks, cut


def parse_nettop(text, proto, table):
    """Add {(proto, local port[, remote, remote port]): (process, pid)} from nettop CSV output."""
    name = ""
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) < 2:
            continue
        cell = parts[1]
        m = re.match(r"(?:tcp|udp)[46] (\S+)<->(\S+)$", cell)
        if not m:
            who = re.match(r"(.*)\.(\d+)$", cell)
            if who:
                name = who[1], int(who[2])
            continue
        ends = []
        for end in m.groups():
            sep = "." if end.count(":") > 1 or end.startswith("*.") else ":"
            host, _, port = end.rpartition(sep)
            ends.append((host.split("%")[0], int(port) if port.isdigit() else 0))
        (_, lport), (rhost, rport) = ends
        if lport and name:
            if rport:
                table[(proto, lport, rhost, rport)] = name
            table.setdefault((proto, lport), name)
    return table
