"""Saved filters and alarms. A rule is a named filter with an optional alarm."""
import collections
import os
import shlex

from . import store
from .filters import FilterError, compile_filter

PAUSE = 10  # Seconds before the same rule can alert again.
Alert = collections.namedtuple("Alert", "ts rule text packet notify actions", defaults=[None])
SOUNDS = ("Basso", "Blow", "Bottle", "Frog", "Funk", "Glass", "Hero", "Morse", "Ping", "Pop", "Purr", "Sosumi",
          "Submarine", "Tink")  # In /System/Library/Sounds.


def command(text):
    """Split a command line into a program and its arguments. It never goes through a shell."""
    try:
        parts = shlex.split(text)
    except ValueError:
        raise FilterError("The command has an unmatched quote.")
    if parts and not os.path.isabs(parts[0]):
        raise FilterError("Give the full path of the program, for example /usr/bin/say.")
    return parts


def clean(rule):
    """Check a rule and return it in its stored form. Raises FilterError."""
    alarm = rule.get("alarm", "none")
    if alarm not in ("none", "match", "traffic"):
        raise FilterError("The rule has an unknown alarm type.")
    text = str(rule.get("filter", "")).strip()
    if compile_filter(text) is None and alarm != "traffic":
        raise FilterError("Enter a filter for this rule.")
    try:
        nums = {k: max(1, min(top, int(rule.get(k, d)))) for k, d, top in (
            ("count", 1, 100_000), ("seconds", 10, 3600), ("kbps", 1000, 100_000_000))}
    except (TypeError, ValueError):
        raise FilterError("The alarm limits must be whole numbers.")
    sound, run = str(rule.get("sound", "")), str(rule.get("run", "")).strip()
    if sound and sound not in SOUNDS:
        raise FilterError("The rule has an unknown sound.")
    if len(run) > 1000 or not run.isprintable():
        raise FilterError("The command is too long or has unusual characters in it.")
    command(run)
    return {"name": str(rule.get("name", "")).strip()[:80] or text or "All traffic", "filter": text,
            "on": bool(rule.get("on", True)), "alarm": alarm, "notify": bool(rule.get("notify", True)),
            "sound": sound, "run": run, "log": bool(rule.get("log", False)), **nums}


def describe(r):
    if r["alarm"] == "match":
        if r["count"] == 1:
            return "Any packet matches"
        return "%s packets match within %d s" % (format(r["count"], ","), r["seconds"])
    if r["alarm"] == "traffic":
        return "Traffic reaches %s KB/s" % format(r["kbps"], ",")
    return "No alarm"


class _Watch:
    """Running state of one alarm."""

    def __init__(self, rule):
        self.rule, self.match = rule, compile_filter(rule["filter"])
        self.hits, self.quiet = collections.deque(maxlen=rule["count"]), 0
        self.second, self.bytes = 0, 0

    def check(self, p):
        """Return the alert text if this packet sets the alarm off."""
        if self.match and not self.match(p):
            return None
        r = self.rule
        if r["alarm"] == "traffic":
            if int(p.ts) != self.second:
                self.second, self.bytes = int(p.ts), 0
            self.bytes += p.length
            if self.bytes < r["kbps"] * 1000 or p.ts < self.quiet:
                return None
            text = "Traffic reached %s KB in one second" % format(r["kbps"], ",")
        else:
            if p.ts < self.quiet:
                return None
            self.hits.append(p.ts)
            if len(self.hits) < r["count"] or p.ts - self.hits[0] > r["seconds"]:
                return None
            self.hits.clear()
            text = "%s from %s to %s. %s" % (p.proto, p.src, p.dst, p.info[:120])
        self.quiet = p.ts + PAUSE
        return text


class Rules:
    """check() runs on the decode thread. The window reads alerts with take_alerts()."""

    def __init__(self, path=None):
        self.path = path or os.path.join(store.FOLDER, "rules.json")
        self.items, self.problem = [], ""
        self._watches, self._alerts = [], collections.deque(maxlen=1000)
        self._load()

    def _load(self):
        self.items, problem = store.load(self.path, lambda raw: [clean(r) for r in raw], [])
        self.problem = "Your saved rules could not be read. " + problem if problem else ""
        self.rearm()

    def rearm(self):
        """Start all alarms afresh, for new rules or a new capture."""
        self._watches = [_Watch(r) for r in self.items if r["on"] and r["alarm"] != "none"]

    def replace(self, items):
        """Validate, save and switch to a new list. Raises FilterError or OSError, changing nothing."""
        items = [clean(r) for r in items]
        store.save(self.path, items)
        self.items = items
        self.rearm()

    def check(self, p):
        for w in self._watches:
            text = w.check(p)
            if text:
                self._alerts.append(Alert(p.ts, w.rule["name"], text, p, w.rule["notify"], w.rule))

    def post(self, alert):
        """Add an alert from elsewhere, such as watch.py."""
        self._alerts.append(alert)

    def take_alerts(self):
        out = []
        while self._alerts:
            out.append(self._alerts.popleft())
        return out
