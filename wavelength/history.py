"""Daily totals of who used how much data. Kept on this Mac only, without packets, contents, or full host names."""
import collections
import datetime
import os
import re
import sqlite3
import time

from .engine import is_private
from .geo import GEO

DEFAULTS = {"on": True, "days": 90}
MOST_ROWS = 5000  # Per day.
LOCAL, OTHER = "Your own network", "Other sites"
SECOND = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go", "gob", "gouv", "gv", "nom", "mil"}
# What one program exchanged with one website.
Use = collections.namedtuple("Use", "program site country got sent conns")
# days: [(date, received, sent, seconds recorded)], oldest first. new: programs first seen in this period, or None if that can't be known.
# usual: bytes per recorded hour before this period, or None.
Period = collections.namedtuple("Period", "uses seconds days new usual plain")

# macOS programs whose names say little.
NOTES = {"mDNSResponder": "looks up website names", "nsurlsessiond": "background downloads", "apsd": "push notifications",
         "cloudd": "iCloud", "bird": "iCloud Drive", "trustd": "checks certificates", "softwareupdated": "macOS updates",
         "rapportd": "nearby Apple devices", "sharingd": "AirDrop and sharing", "identityservicesd": "iMessage and FaceTime",
         "imagent": "iMessage", "timed": "sets the clock", "syspolicyd": "checks apps", "configd": "network settings",
         "netbiosd": "Windows sharing", "remoted": "nearby Apple devices", "parsecd": "Siri suggestions", "assistantd": "Siri",
         "photolibraryd": "Photos", "mediaanalysisd": "Photos", "accountsd": "accounts", "locationd": "location",
         "replicatord": "nearby Apple devices", "Safari and web views": "", "airportd": "Wi-Fi", "AirPlayXPCHelper": "AirPlay"}


def program_of(process):
    """The name people know. Helpers count for the app they belong to."""
    if process.startswith("com.apple.WebKit"):
        return "Safari and web views"
    return re.sub(r" (?:Helper|He|Hel|Help|Helpe|H|Web Content|Networking)(?: ?\(.*)?$", "", process) if " " in process else process


def site_of(host, remote):
    """google.com for www.google.com. Without a name, the owner of the address."""
    if is_private(remote) or remote.startswith(("224.", "239.", "255.", "ff")):
        return LOCAL
    parts = host.rstrip(".").lower().split(".")
    if len(parts) >= 2 and re.fullmatch(r"[a-z][a-z0-9-]*", parts[-1]):
        return ".".join(parts[-3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in SECOND else -2:])
    return GEO.find(remote).owner or remote


def merge(rows):
    """[Use] from ((process, host, remote address), received, sent, connections)."""
    sums = {}
    for (process, host, remote), got, sent, n in rows:
        site = site_of(host, remote)
        t = sums.setdefault((program_of(process), site, "" if site == LOCAL else GEO.find(remote).country), [0, 0, 0])
        t[0], t[1], t[2] = t[0] + got, t[1] + sent, t[2] + n
    return [Use(*k, *v) for k, v in sums.items()]


def of_capture(e):
    """The Period of the packets in the engine, including connections that have left its table."""
    with e.lock:
        rows = [((c.process, c.host or e.names.get(c.remote, ""), c.remote), c.in_b, c.out_b, 1)
                for c in e.conns.values() if c.dir != "pass"] + [(k, *v) for k, v in e.past.items()]
        plain = sorted({(program_of(c.process), site_of(c.host, c.remote)) for c in e.conns.values()
                        if c.app in ("HTTP", "FTP", "Telnet", "POP3", "IMAP", "SMTP") and c.dir != "pass" and not is_private(c.remote)})
        s = e.stats
        seconds = s.last - s.first if s.first is not None else 0
    return Period(merge(rows), seconds, [], None, None, plain)


def day_of(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def back(day, n):
    return (datetime.date.fromisoformat(day) - datetime.timedelta(n)).isoformat()


class History:
    """collect() and the reading functions belong to the window's thread. retired() is called with the engine locked."""

    def __init__(self, path, settings=None):
        self.path, self.db, self.problem = path, None, ""
        self.settings = {**DEFAULTS, **{k: v for k, v in (settings or {}).items() if k in DEFAULTS and type(v) is type(DEFAULTS[k])}}
        self.settings["days"] = min(3650, max(1, self.settings["days"]))
        self.recording, self.marks, self.epoch, self.gone, self.last = False, {}, None, {}, None

    # ---- the file ----
    def _open(self):
        if self.db is None:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
            try:
                self._prepare()
            except sqlite3.DatabaseError as e:
                if isinstance(e, sqlite3.OperationalError):
                    raise
                self.db.close()  # Damaged. Keep it under another name and start again.
                self.db = None
                os.replace(self.path, self.path + ".damaged")
                os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
                self.problem = "The history was damaged, so a new one was started. The old file was kept as %s.damaged." % self.path
                self._prepare()
        return self.db

    def _prepare(self):
        self.db = sqlite3.connect(self.path, timeout=2)
        with self.db:
            self.db.execute("PRAGMA secure_delete = ON")
            self.db.execute("CREATE TABLE IF NOT EXISTS usage (day TEXT, program TEXT, site TEXT, country TEXT, got INTEGER, sent INTEGER, "
                            "conns INTEGER, PRIMARY KEY (day, program, site, country)) WITHOUT ROWID")
            self.db.execute("CREATE TABLE IF NOT EXISTS days (day TEXT PRIMARY KEY, seconds REAL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS programs (program TEXT PRIMARY KEY, first TEXT)")

    def close(self):
        if self.db:
            self.db.close()
            self.db = None

    def forget(self):
        """Delete everything. Raises OSError or sqlite3.Error."""
        self.gone.clear()
        db = self._open()
        with db:
            for table in ("usage", "days", "programs"):
                db.execute("DELETE FROM " + table)
        db.execute("VACUUM")

    # ---- recording ----
    def retired(self, c):
        """A connection leaves the engine's table. Its last bytes still count."""
        got, sent = self.marks.pop(c.id, (0, 0))
        if self.recording and c.dir != "pass" and not c.remote.startswith("127.") and c.remote != "::1":
            t = self.gone.setdefault((c.process, c.host, c.remote), [0, 0, 0])
            t[0], t[1], t[2] = t[0] + c.in_b - got, t[1] + c.out_b - sent, t[2] + (not (got or sent))

    def begin(self, now):
        self.recording, self.marks, self.epoch, self.gone, self.last = self.settings["on"], {}, None, {}, now

    def end(self, e, now):
        self.collect(e, now, True)
        self.recording = False

    def collect(self, e, now, final=False):
        """Save what was added since the last call."""
        if not self.recording:
            return
        with e.lock:
            if e.epoch != self.epoch:
                self.epoch, self.marks = e.epoch, {}
            rows, self.gone = [(k, *v) for k, v in self.gone.items()], {}
            for c in e.conns.values():
                old = self.marks.get(c.id)
                if c.dir == "pass" or c.remote.startswith("127.") or c.remote == "::1" or old == (c.in_b, c.out_b) or not c.process and not final and now - c.first < 5:
                    continue  # A new connection gets a moment, so that its program can be found.
                got, sent = old or (0, 0)
                rows.append(((c.process, c.host or e.names.get(c.remote, ""), c.remote), c.in_b - got, c.out_b - sent, not old))
                self.marks[c.id] = c.in_b, c.out_b
        seconds, self.last = min(max(0, now - self.last), 30), now  # Longer means that the Mac was asleep.
        try:
            self._store(day_of(now), merge(rows), seconds)
        except (OSError, sqlite3.Error) as err:
            self.recording, self.problem = False, "The history can't be saved, so it stopped. %s" % err

    def _store(self, day, uses, seconds):
        db = self._open()
        with db:
            if not db.execute("SELECT 1 FROM days WHERE day = ?", (day,)).fetchone():
                oldest = back(day, self.settings["days"] - 1)
                for table in ("usage", "days"):
                    db.execute("DELETE FROM %s WHERE day < ?" % table, (oldest,))
            full = db.execute("SELECT COUNT(*) FROM usage WHERE day = ?", (day,)).fetchone()[0] + len(uses) > MOST_ROWS
            for u in uses:
                if full and not db.execute("SELECT 1 FROM usage WHERE day = ? AND program = ? AND site = ? AND country = ?",
                                           (day, *u[:3])).fetchone():
                    u = u._replace(site=OTHER, country="")
                db.execute("INSERT INTO usage VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET got = got + excluded.got, "
                           "sent = sent + excluded.sent, conns = conns + excluded.conns", (day, *u))
                if u.program:
                    db.execute("INSERT OR IGNORE INTO programs VALUES (?, ?)", (u.program, day))
            db.execute("INSERT INTO days VALUES (?, ?) ON CONFLICT DO UPDATE SET seconds = seconds + excluded.seconds", (day, seconds))

    # ---- reading ----
    def read(self, days, now):
        """The Period of the last days, today included. Raises OSError or sqlite3.Error."""
        db, today = self._open(), day_of(now)
        start = back(today, days - 1)
        uses = [Use(*r) for r in db.execute("SELECT program, site, country, SUM(got), SUM(sent), SUM(conns) FROM usage "
                                            "WHERE day >= ? GROUP BY program, site, country", (start,))]
        bytes_of = {d: (g, s) for d, g, s in db.execute("SELECT day, SUM(got), SUM(sent) FROM usage GROUP BY day")}
        recorded = dict(db.execute("SELECT day, seconds FROM days"))
        line = [(d, *bytes_of.get(d, (0, 0)), recorded.get(d, 0)) for d in (back(today, n) for n in range(days - 1, -1, -1))]
        new = None
        if any(d < start for d in recorded):  # Otherwise everything would be new.
            new = [r[0] for r in db.execute("SELECT program FROM programs WHERE first >= ? ORDER BY program", (start,))]
        before = sorted(sum(bytes_of.get(d, (0, 0))) / s * 3600 for d, s in recorded.items() if d < start and s >= 1800)
        usual = before[len(before) // 2] if len(before) >= 3 else None
        return Period(uses, sum(x[3] for x in line), line, new, usual, [])
