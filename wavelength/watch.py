"""Alarms for things never seen before: devices, addresses and programs.

Each alarm first learns for a few minutes of capture, so that everything already on the
network does not count as new.
"""
import ipaddress
import os
import threading

from . import store
from .engine import is_private
from .names import BOOK
from .rules import PAUSE, Alert

LEARN = 300  # Seconds of capture.
KINDS = {"device": ("New device", "new devices"), "address": ("Unknown address", "unknown addresses"),
         "program": ("Program new to the network", "programs new to the network")}
LIMIT = 50_000
DEFAULTS = {"device": True, "address": True, "program": True, "everywhere": False, "notify": True}


def _clean(raw):
    out = {}
    for kind in KINDS:
        part = raw.get(kind, {})
        out[kind] = {"left": max(0.0, min(LEARN, float(part.get("left", LEARN)))),
                     "known": {str(k): float(v) for k, v in part.get("known", {}).items()}}
    return out


def vendor(mac):
    """Maker of a network card, from the list that comes with Scapy."""
    try:
        if int(mac[:2], 16) & 2:
            return "private address"
        from scapy.all import conf
        name = conf.manufdb._get_manuf(mac)
        return "" if name == mac else name
    except Exception:  # An optional extra from a private Scapy function.
        return ""


class Watch:
    def __init__(self, post, path=None, settings=None):
        self.post = post  # Called with each Alert.
        self.path = path or os.path.join(store.FOLDER, "known.json")
        self.settings = {k: bool((settings or {}).get(k, v)) for k, v in DEFAULTS.items()}
        self.data, self.problem = store.load(self.path, _clean, _clean({}))
        self.dirty, self.lock = False, threading.Lock()
        self.rearm()

    def rearm(self):
        """Call before a new capture."""
        with self.lock:
            self.last, self.quiet = None, dict.fromkeys(KINDS, 0)
            self.waiting = {k: [] for k in KINDS}

    def forget(self):
        with self.lock:
            self.data, self.dirty = _clean({}), True
        self.save()

    def save(self):
        """Raises OSError."""
        with self.lock:
            if not self.dirty:
                return
            store.save(self.path, self.data)
            self.dirty = False

    def learning(self):
        """Longest remaining learning time in seconds, over the alarms that are on."""
        return max((self.data[k]["left"] for k in KINDS if self.settings[k]), default=0)

    def check(self, p, local=()):
        """Called with each stored live packet, on the decode thread."""
        s = self.settings
        with self.lock:
            step = min(60, max(0, p.ts - self.last)) if self.last is not None else 0
            if self.last is None or step >= 1:
                self.last = p.ts
                for kind in KINDS:
                    if s[kind] and self.data[kind]["left"]:
                        self.data[kind]["left"], self.dirty = max(0, self.data[kind]["left"] - step), True
                    if self.waiting[kind] and p.ts >= self.quiet[kind]:
                        self._emit(kind, p.ts, p)
            if s["device"] and p.smac and p.dir != "out" and p.smac not in self.data["device"]["known"] \
                    and not int(p.smac[:2], 16) & 1 and p.smac != "00:00:00:00:00:00" and p.src not in local:
                self._device(p)
            if s["address"]:
                for ip in ((p.src, p.dst) if s["everywhere"] else (p.src,)):
                    if ip not in self.data["address"]["known"] and ip not in local:
                        self._address(ip, p)

    def _device(self, p):
        maker = vendor(p.smac)
        near = self._kind_of(p.src) == "local"
        text = p.smac + (" (%s)" % maker if maker else "") + (", address %s" % p.src if near else "")
        self._new("device", p.smac, text, p, BOOK.of(p.smac))
        if near:  # One alert is enough for one newcomer.
            self._remember("address", p.src, p.ts)

    @staticmethod
    def _kind_of(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if a.is_multicast or a.is_unspecified or a.is_loopback or ip.endswith(".255") or a.is_reserved:
            return ""
        return "local" if is_private(ip) else "remote"

    def _address(self, ip, p):
        kind = self._kind_of(ip)
        if not kind or kind == "remote" and not self.settings["everywhere"]:
            return
        text = ip
        if kind == "remote":
            from .geo import GEO
            place = GEO.find(ip)
            text += "".join(", " + x for x in (place.owner, place.country) if x)
        self._new("address", ip, text, p, BOOK.of(ip))

    def program(self, name, conn, find_packet):
        """Called when a live connection is first matched to a program, on the process thread."""
        if not self.settings["program"]:
            return
        with self.lock:
            if not {name, name[:15]}.isdisjoint(self.data["program"]["known"]):  # Names used to be cut to 15 letters.
                return
        p = find_packet()
        with self.lock:
            text = "%s, talking to %s port %d" % (name, conn.host or BOOK.full(conn.remote), conn.rport)
            self._new("program", name, text, p, "", conn.last)

    def _remember(self, kind, key, ts):
        known = self.data[kind]["known"]
        if len(known) >= LIMIT:
            del known[next(iter(known))]
        known[key], self.dirty = ts, True

    def _new(self, kind, key, text, p, name, ts=None):
        ts = p.ts if p else ts
        self._remember(kind, key, ts)
        if self.data[kind]["left"] or name:  # Still learning, or the user has named it.
            return
        self.waiting[kind].append((text, p))
        if ts >= self.quiet[kind]:
            self._emit(kind, ts, p)

    def _emit(self, kind, ts, p):
        """One alert for everything that is waiting, so a busy moment can't cause a flood."""
        got, self.waiting[kind] = self.waiting[kind], []
        title, many = KINDS[kind]
        text = got[0][0] if len(got) == 1 else "%d %s: %s%s" % (
            len(got), many, "; ".join(t for t, _ in got[:4]), " and more" if len(got) > 4 else "")
        self.quiet[kind] = ts + PAUSE
        self.post(Alert(ts, title, text, got[0][1], self.settings["notify"]))
