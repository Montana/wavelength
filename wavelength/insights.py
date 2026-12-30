"""Turns a Period of history.py into plain sentences and a table."""
import collections
import re

from .filters import quote
from .history import LOCAL, NOTES, OTHER
from .summary import human

# filter: shows the packets behind it. group and key: the row of the table that it is about.
Finding = collections.namedtuple("Finding", "text filter group key")
GROUPS = ("program", "site", "country")


def named(program):
    note = NOTES.get(program)
    return "%s (%s)" % (program, note) if note else program or "Unknown programs"


def listed(names, most=3):
    names = list(names)
    if len(names) > most:
        names = names[:most] + ["%d more" % (len(names) - most)]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def duration(s):
    s = int(s)
    if s < 60:
        return "%d second%s" % (s, "" if s == 1 else "s")
    h, m = s // 3600, s % 3600 // 60
    return " ".join(x for x in ("%d h" % h if h else "", "%d min" % m if m or not h else "") if x)


def filter_for(group, key):
    if not key or key in (LOCAL, OTHER):
        return ""
    if group == "program":
        return "process " + quote("WebKit" if key == "Safari and web views" else key)
    if group == "country":
        return "country " + quote(key)
    if re.fullmatch(r"[\d.]+|[\da-f:.]*:[\da-f:.]*", key):
        return "ip " + key
    return "host " + quote(key) if re.fullmatch(r"[\w-]+(\.[\w-]+)+", key) else "owner " + quote(key)


def totals(uses, group):
    """[(key, received, sent, connections)], largest first."""
    sums = {}
    for u in uses:
        t = sums.setdefault(getattr(u, group), [0, 0, 0])
        t[0], t[1], t[2] = t[0] + u.got, t[1] + u.sent, t[2] + u.conns
    return sorted(((k, *v) for k, v in sums.items()), key=lambda r: (-(r[1] + r[2]), r[0]))


def headline(p, when):
    got, sent = sum(u.got for u in p.uses), sum(u.sent for u in p.uses)
    when = "Today" if when == "Today" else "In the " + when[0].lower() + when[1:] if when.startswith("Last") else "In t" + when[1:]
    return "%s, your Mac received %s and sent %s." % (when, human(got), human(sent))


def findings(p, today=False):
    out, whole = [], sum(u.got + u.sent for u in p.uses)
    if not whole:
        return out

    def add(text, group="", key=""):
        out.append(Finding(text, filter_for(group, key), group, key))

    programs = totals(p.uses, "program")
    known = [r for r in programs if r[0]]
    if known:
        k, got, sent, _ = known[0]
        add("%s used the most data: %s, %d%% of the total." % (named(k), human(got + sent), round((got + sent) / whole * 100)), "program", k)
    sites = [r for r in totals(p.uses, "site") if r[0] not in (LOCAL, OTHER)]
    if sites:
        k, got, sent, _ = sites[0]
        who = [r[0] for r in totals([u for u in p.uses if u.site == k], "program") if r[0]]
        add("The busiest website or service was %s, with %s%s." % (
            k, human(got + sent), ", used by " + listed(map(named, who), 2) if who else ""), "site", k)
    for k, got, sent, _ in known:
        if sent > 5_000_000 and sent > 2 * got:
            add("%s mostly sends: %s sent, %s received. That is normal for backups, uploads and video calls." % (
                named(k), human(sent), human(got)), "program", k)
            break
    if p.new:
        add("%d program%s used the network for the first time: %s." % (len(p.new), "" if len(p.new) == 1 else "s", listed(map(named, p.new), 4)),
            "program", p.new[0])
    elif p.new is not None:
        add("No program used the network for the first time.")
    if today and p.usual and p.seconds >= 1800:
        now = whole / p.seconds * 3600
        if now > 2 * p.usual or now < p.usual / 2:
            add("That is %s than usual: %s per hour, compared with about %s." % ("more" if now > p.usual else "less", human(now), human(p.usual)))
        else:
            add("That is about as much as usual, %s per hour." % human(now))
    places = [r for r in totals(p.uses, "country") if r[0]]
    if len(places) > 1:
        add("The data went to and from %d countries, most of it %s." % (len(places), listed([r[0] for r in places[:3]])), "country", places[0][0])
    elif places:
        add("All of the internet data went to and from %s." % places[0][0], "country", places[0][0])
    if p.plain:
        where = sorted({site for _, site in p.plain})
        out.append(Finding("Not encrypted, so others on the way could read it: traffic with %s." % listed(where),
                           "http or ftp or telnet or pop3 or imap or smtp", "site", where[0]))
    unknown = sum(got + sent for k, got, sent, _ in programs if not k)
    if known and unknown > whole * .05:
        add("For %s, the program could not be found." % human(unknown), "program", "")
    return out
