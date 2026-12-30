"""Exports the statistics as a web page or as CSV. Everything in them can come from the network,
so it is escaped for the format it goes into."""
import csv
import html
import os
import re
import time

from . import store, summary
from .geo import CREDIT, CREDIT_URL, GEO

STYLE = """body{font:14px -apple-system,sans-serif;color:#202020;background:#fff;max-width:1100px;margin:32px auto;padding:0 24px}
h1{font-size:24px;margin-bottom:4px}h2{font-size:17px;margin:32px 0 8px}p{color:#5a5a5a;margin:4px 0}
.wide{overflow-x:auto}table{border-collapse:collapse;width:100%}
th{text-align:left;font-weight:600;border-bottom:1px solid #d4d4d4;padding:5px 8px}
td{padding:4px 8px;border-bottom:1px solid #eee;vertical-align:top}
.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.s{background:linear-gradient(#cfe2f6,#cfe2f6) no-repeat 0 50%/var(--w) 70%}"""


def tables(engine):
    found = [summary.protocols(engine), summary.hosts(engine, 100), summary.programs(engine), summary.sizes(engine),
             summary.devices(engine), summary.countries(engine), summary.calls(engine)]
    return [t for t in found if t.rows]


def overview(engine, title):
    with engine.lock:
        s = engine.stats
        t, first, last, small, big = dict(s.totals), s.first, s.last, s.smallest, s.biggest
        ignored, conns = engine.ignored, engine.next_conn - 1
    size, span = t["in"] + t["out"] + t["pass"], (last - first) if t["packets"] else 0
    rows = [("Capture", title or "Untitled"), ("Report made", summary.clock(time.time())[0])]
    if t["packets"]:
        rows += [("First packet", summary.clock(first)[0]), ("Last packet", summary.clock(last)[0]),
                 ("Length", "%.1f s" % span), ("Packets", format(t["packets"], ",")),
                 ("Received", summary.human(t["in"])), ("Sent", summary.human(t["out"])),
                 ("Between other addresses", summary.human(t["pass"])),
                 ("Average rate", summary.human(size / max(span, 1)) + "/s"), ("Connections", format(conns, ",")),
                 ("Packet size", "%d bytes on average, from %d to %d" % (size / t["packets"], small, big))]
    if ignored:
        rows.append(("Ignored by capture rules", "%s packets" % format(ignored, ",")))
    return rows


def as_html(engine, title):
    x = lambda s: html.escape(str(s))
    out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Wavelength report</title><style>", STYLE,
           "</style></head><body><h1>Wavelength report</h1><table>"]
    out += ["<tr><th>%s</th><td>%s</td></tr>" % (x(a), x(b)) for a, b in overview(engine, title)]
    out.append("</table>")
    for t in tables(engine):
        numeric = [not isinstance(sort, str) for _, sort in t.rows[0].cells]
        shares = t.rows[0].share is not None
        out.append("<h2>%s</h2><div class='wide'><table><tr>" % x(t.title))
        out += ["<th%s>%s</th>" % (" class='n'" if n else "", x(h)) for h, n in zip(t.heads, numeric)]
        out.append("<th>Share</th></tr>" if shares else "</tr>")
        for r in t.rows:
            out.append("<tr>")
            out += ["<td%s>%s</td>" % (" class='n'" if n else "", x(text)) for (text, _), n in zip(r.cells, numeric)]
            if shares:
                out.append("<td class='s' style='--w:%.1f%%'>%s</td>" % (r.share * 100, x(summary.percent(r.share))))
            out.append("</tr>")
        out.append("</table></div>")
    out.append("<p style='margin-top:32px'>Country and network owner: <a href='%s'>%s</a>, CC BY 4.0, %s.</p></body></html>"
               % (CREDIT_URL, x(CREDIT), x(GEO.date or "no data")))
    return "".join(out)


def _plain(v):
    """A CSV cell. Spreadsheets would run text that starts like a formula."""
    v = str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def write_csv(f, engine, title):
    """One file with a block per table. Sizes are plain bytes, so they can be added up."""
    w = csv.writer(f)
    w.writerow(["Wavelength report"])
    w.writerows([a, _plain(b)] for a, b in overview(engine, title))
    for t in tables(engine):
        w.writerow([])
        w.writerow([t.title])
        w.writerow(t.heads + (["Share"] if t.rows[0].share is not None else []))
        for r in t.rows:
            w.writerow([_plain(text) if isinstance(sort, str) else sort for text, sort in r.cells] +
                       (["%.4f" % r.share] if r.share is not None else []))
    w.writerow([])
    w.writerow(["Country and network owner: %s (%s), CC BY 4.0, %s" % (CREDIT, CREDIT_URL, GEO.date or "no data")])


def save(path, engine, title):
    """Raises OSError."""
    if path.lower().endswith(".csv"):
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            write_csv(f, engine, title)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(as_html(engine, title))


AUTO = {"on": False, "minutes": 60, "keep": 48, "kind": "html", "folder": os.path.join(store.FOLDER, "Reports")}
OURS = re.compile(r"(?:wavelength|heddle)-report-\d{8}-\d{6}\.(html|csv)")


def clean_auto(raw):
    """Check the settings for scheduled reports. Raises ValueError."""
    s = {**AUTO, **{k: v for k, v in dict(raw or {}).items() if k in AUTO}}
    s["on"], s["minutes"], s["keep"], s["folder"] = bool(s["on"]), int(s["minutes"]), int(s["keep"]), str(s["folder"]).strip()
    if s["kind"] not in ("html", "csv") or not 1 <= s["minutes"] <= 10080 or not 1 <= s["keep"] <= 10000:
        raise ValueError("The report settings are out of range.")
    if not os.path.isabs(s["folder"]):
        raise ValueError("Choose a folder for the reports.")
    return s


class Schedule:
    """Saves a report every so often during a live capture, and once more when it ends."""

    def __init__(self, settings=None):
        self.settings, self.next = clean_auto(settings), None

    def begin(self, now):
        self.next = now + self.settings["minutes"] * 60 if self.settings["on"] else None

    def check(self, engine, title, now, last=False):
        """Returns the path of a new report, or None. Raises OSError after turning itself off."""
        if self.next is None or now < self.next and not last:
            return None
        self.next = None if last else now + self.settings["minutes"] * 60
        if not engine.stats.totals["packets"]:
            return None
        s = self.settings
        try:
            os.makedirs(s["folder"], mode=0o700, exist_ok=True)
            path = os.path.join(s["folder"], time.strftime("wavelength-report-%Y%m%d-%H%M%S.", time.localtime(now)) + s["kind"])
            save(path, engine, title)
            old = sorted((n for n in os.listdir(s["folder"]) if OURS.fullmatch(n)), key=lambda n: n.split("-report-")[1])[:-s["keep"]]
            for name in old:
                os.remove(os.path.join(s["folder"], name))
        except OSError:
            self.next = None
            raise
        return path


def write_packets(f, packets, with_bytes=False):
    """The packet table as CSV, or as text with the bytes of each packet."""
    from .views import clock, hexdump
    if not with_bytes:
        w = csv.writer(f)
        w.writerow(["No.", "Time", "Direction", "Protocol", "Source", "Source port", "Destination", "Destination port",
                    "Length", "Program", "Info"])
    for p in packets:
        when = time.strftime("%Y-%m-%d ", time.localtime(p.ts)) + clock(p.ts)
        ports = (p.sport, p.dport) if p.has_ports else ("", "")
        who = p.conn.process if p.conn else ""
        if with_bytes:
            f.write("%d  %s  %s  %s%s > %s%s  %d bytes  %s\n%s\n\n" % (
                p.no, when, p.proto, p.src, ":%s" % ports[0] if ports[0] else "", p.dst, ":%s" % ports[1] if ports[1] else "",
                p.length, p.info, hexdump(p.data)))
        else:
            w.writerow([p.no, when, p.dir, p.proto, p.src, ports[0], p.dst, ports[1], p.length, _plain(who), _plain(p.info)])
