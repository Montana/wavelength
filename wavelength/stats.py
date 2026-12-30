"""Running totals, protocol breakdown and bandwidth over time."""
import collections
import time
from bisect import bisect_left

WAYS = {"in": 0, "out": 1, "pass": 2}
QUIET = (0, 0, 0, 0)
SIZES = (79, 159, 319, 639, 1279, 1514)  # Upper limits. Larger packets form one more group.
MAX_HOSTS = 20_000
MAX_DEVICES = 5_000


class Stats:
    def __init__(self, live):
        self.live = live
        self.secs = {}  # second: [bytes in, bytes out, bytes passing, packets]
        self.protos = collections.defaultdict(lambda: [0, 0])
        self.totals = {"packets": 0, "in": 0, "out": 0, "pass": 0}
        self._bins = None
        self.sizes = [[0, 0] for _ in range(len(SIZES) + 1)]  # [packets, bytes] per group
        self.smallest = self.biggest = 0
        self.first = self.last = None
        self.hosts = {}  # address: [bytes from it, bytes to it, packets]
        self.devices = {}  # MAC address: [bytes from it, bytes to it, packets, first, last, {IP: True}]
        self.programs = {}  # Totals of connections that have left the table: [received, sent, packets, connections]

    def count(self, p, conn):
        self.totals["packets"] += 1
        self.totals[p.dir] += p.length
        # The later segments of a TLS or HTTP stream count as that protocol, not as plain TCP.
        name = conn.app if conn and conn.app and p.proto in ("TCP", "UDP") and p.end > p.pay else p.proto
        self.protos[name][0] += 1
        self.protos[name][1] += p.length
        rec = self.secs.get(int(p.ts))
        if rec is None:
            rec = self.secs[int(p.ts)] = [0, 0, 0, 0]
            if self.live and len(self.secs) > 7200:
                for k in sorted(self.secs)[:3600]:
                    del self.secs[k]
        rec[WAYS[p.dir]] += p.length
        rec[3] += 1
        n = p.length
        group = self.sizes[bisect_left(SIZES, n)]
        group[0] += 1
        group[1] += n
        if self.first is None:
            self.first = self.last = p.ts
            self.smallest = self.biggest = n
        elif n > self.biggest:
            self.biggest = n
        elif n < self.smallest:
            self.smallest = n
        if p.ts > self.last:
            self.last = p.ts
        elif p.ts < self.first:
            self.first = p.ts
        if conn:
            self._host(p.src, 0, n)
            self._host(p.dst, 1, n)

    def _host(self, address, way, n):
        h = self.hosts.get(address)
        if h is None:
            if len(self.hosts) >= MAX_HOSTS:  # Forget the half with the least traffic.
                for k in sorted(self.hosts, key=lambda k: self.hosts[k][0] + self.hosts[k][1])[:MAX_HOSTS // 2]:
                    del self.hosts[k]
            h = self.hosts[address] = [0, 0, 0]
        h[way] += n
        h[2] += 1

    def device(self, p, near):
        """Count a packet for both network cards. near: its source address is on a private network."""
        for way, mac in ((0, p.smac), (1, p.dmac)):
            d = self.devices.get(mac)
            if d is None:
                if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00" or len(self.devices) >= MAX_DEVICES:
                    continue  # Multicast and broadcast are not devices.
                d = self.devices[mac] = [0, 0, 0, p.ts, p.ts, {}]
            d[way] += p.length
            d[2] += 1
            d[4] = p.ts
            if way == 0 and near and p.src not in d[5] and len(d[5]) < 8:
                d[5][p.src] = True

    def retire(self, c):
        t = self.programs.setdefault(c.process, [0, 0, 0, 0])
        for i, v in enumerate((c.in_b, c.out_b, c.in_p + c.out_p, 1)):
            t[i] += v

    def by_protocol(self):
        """[(protocol, packets, bytes)], largest first."""
        return sorted(((k, *v) for k, v in self.protos.items()), key=lambda r: -r[2])

    def last_second(self):
        """The latest complete second: [bytes in, bytes out, bytes passing, packets]."""
        return self.secs.get(int(time.time()) - 1, QUIET)

    # Both timelines are (start, step in seconds, [[in, out, passing, packets] per second]).
    def recent(self, count=180):
        t0 = int(time.time()) - count
        return t0, 1.0, [list(self.secs.get(t0 + i, QUIET)) for i in range(count)]

    def whole(self, packets, count=180):
        if not packets:
            return None
        mark = packets[-1].no
        if self._bins and self._bins[0] == mark:
            return self._bins[1]
        t0, t1 = min(p.ts for p in packets), max(p.ts for p in packets)
        step = max((t1 - t0) / count, 1.0)
        bins = [[0, 0, 0, 0] for _ in range(min(count, int((t1 - t0) / step) + 1))]
        for p in packets:
            b = bins[min(len(bins) - 1, int((p.ts - t0) / step))]
            b[WAYS[p.dir]] += p.length
            b[3] += 1
        r = t0, step, [[v / step for v in b] for b in bins]
        self._bins = (mark, r)
        return r
