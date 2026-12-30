"""The statistics tables, used by the Statistics tab and by the exported report."""
import collections
import time

from .engine import is_private
from .filters import quote
from .geo import GEO
from .names import BOOK
from .stats import SIZES
from .watch import vendor

# cells: [(text, value to sort by)]. share: part of all bytes, or None. filter: shows the row's packets.
Row = collections.namedtuple("Row", "key cells share filter")
MULTICAST = {str(n) for n in range(224, 240)}
Table = collections.namedtuple("Table", "title heads rows")


def human(n, suffix="B"):
    for unit in ("", "K", "M", "G"):
        if n < 1000 or unit == "G":
            return "%.*f %s%s" % (0 if not unit or n >= 100 else 1, n, unit, suffix)
        n /= 1000


def percent(part):
    return "<0.1%" if 0 < part < .001 else "%.1f%%" % (part * 100)


size = lambda n: (human(n), n)
count = lambda n: (format(n, ","), n)
word = lambda s: (s, s.lower())


def clock(ts):
    text = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    return text, text


def _known(address):
    """Text for the Name column, which stays empty when there is no name."""
    return word(BOOK.of(address))


def protocols(e):
    rows = e.protocol_totals()
    total = sum(r[2] for r in rows) or 1
    return Table("Protocols", ["Protocol", "Packets", "Bytes"],
                 [Row(k, [word(k), count(n), size(b)], b / total, "") for k, n, b in rows])


def hosts(e, limit=500):
    with e.lock:
        found = [(k, *v) for k, v in e.stats.hosts.items()]
        names, total = dict(e.names), sum(e.stats.totals[k] for k in ("in", "out", "pass")) or 1
        for c in e.conns.values():
            if c.host:
                names[c.remote] = c.host
    found.sort(key=lambda r: -(r[1] + r[2]))
    rows = []
    for ip, got, sent, n in found[:limit]:
        g = GEO.find(ip)
        rows.append(Row(ip, [word(ip), _known(ip), word(names.get(ip, "")), word(g.country), word(g.owner),
                             size(got), size(sent), count(n)], (got + sent) / total, "ip " + ip))
    return Table("Top hosts", ["Address", "Name", "Host", "Country", "Network owner", "From host", "To host", "Packets"], rows)


def programs(e):
    with e.lock:
        sums = {k: list(v) for k, v in e.stats.programs.items()}
        for c in e.conns.values():
            t = sums.setdefault(c.process, [0, 0, 0, 0])
            for i, v in enumerate((c.in_b, c.out_b, c.in_p + c.out_p, 1)):
                t[i] += v
    total = sum(v[0] + v[1] for v in sums.values()) or 1
    return Table("Programs", ["Program", "Received", "Sent", "Packets", "Connections"],
                 [Row(k, [word(k or "Not known"), size(v[0]), size(v[1]), count(v[2]), count(v[3])],
                      (v[0] + v[1]) / total, "process " + quote(k) if k else "")
                  for k, v in sorted(sums.items(), key=lambda r: -(r[1][0] + r[1][1]))])


def sizes(e):
    with e.lock:
        groups = [tuple(g) for g in e.stats.sizes]
    total, rows, low = sum(g[0] for g in groups) or 1, [], 0
    for (n, b), top in zip(groups, SIZES + (None,)):
        name = "%d to %d bytes" % (low, top) if top else "%d bytes or more" % low
        flt = "size >= %d" % low + (" and size <= %d" % top if top else "")
        rows.append(Row(low, [(name, "%05d" % low), count(n), size(b)], n / total, flt))
        low = (top or 0) + 1
    return Table("Packet sizes", ["Packet size", "Packets", "Bytes"], rows)


def devices(e):
    with e.lock:
        found = [(k, *v[:5], list(v[5])) for k, v in e.stats.devices.items()]
        local = set(e.local) if e.source == "live" else set()
    total, rows = sum(r[1] + r[2] for r in found) or 1, []
    for mac, got, sent, n, first, last, ips in sorted(found, key=lambda r: -(r[1] + r[2])):
        name = BOOK.of(mac) or next((BOOK.of(ip) for ip in ips if BOOK.of(ip)), "") or \
            ("This Mac" if local & set(ips) else "")
        rows.append(Row(mac, [word(mac), word(name), word(vendor(mac)), word(", ".join(ips)), size(got), size(sent),
                              count(n), clock(first), clock(last)], (got + sent) / total, "mac " + mac))
    return Table("Devices", ["MAC address", "Name", "Maker", "Addresses", "From device", "To device", "Packets",
                             "First seen", "Last seen"], rows)


def countries(e):
    with e.lock:
        found = [(k, *v) for k, v in e.stats.hosts.items()]
        total = sum(e.stats.totals[k] for k in ("in", "out", "pass")) or 1
    sums = {}
    for ip, got, sent, n in found:
        if is_private(ip) or ip.startswith(("0.0.0.0", "255.", "ff")) or ip.split(".")[0] in MULTICAST:
            continue
        g = GEO.find(ip)
        t = sums.setdefault((g.country, g.code), [0, 0, 0, 0])
        for i, v in enumerate((got, sent, n, 1)):
            t[i] += v
    return Table("Countries", ["Country", "From hosts", "To hosts", "Packets", "Hosts"],
                 [Row(name, [word(name or "Not known"), size(v[0]), size(v[1]), count(v[2]), count(v[3])],
                      (v[0] + v[1]) / total, "country " + code if code else "")
                  for (name, code), v in sorted(sums.items(), key=lambda r: -(r[1][0] + r[1][1]))])


def calls(e):
    rows = []
    for c in e.call_rows():
        s = c["streams"]
        want, lost = sum(x["expected"] for x in s), sum(x["lost"] for x in s)
        rows.append(Row(c["id"], [word(c["from"]), word(c["to"]), word(c["state"]), clock(c["start"]),
                                  ("%.1f s" % c["duration"], c["duration"]), count(sum(x["packets"] for x in s)),
                                  ("%.1f%%" % (lost / want * 100) if want else "", lost / want if want else 0),
                                  ("%.1f ms" % max(x["jitter"] for x in s) if s else "", max((x["jitter"] for x in s), default=0))],
                        None, "call %d" % c["id"]))
    return Table("Calls", ["From", "To", "State", "Started", "Duration", "Audio packets", "Lost", "Jitter"], rows)
