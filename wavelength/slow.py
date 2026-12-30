"""Finds out why the network is slow: the Wi-Fi, the router, the internet connection, DNS, the website, or a busy program."""
import concurrent.futures
import json
import os
import re
import secrets
import socket
import ssl
import statistics
import struct
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field

from . import macos
from .insights import named
from .summary import human

GOOD, SLOW, BAD, UNKNOWN = "Good", "Slow", "Problem", "Not known"
OUTSIDE = "captive.apple.com"  # macOS itself asks this host whether the internet works.
NAMES = {"wifi": "Wi-Fi signal", "router": "Router", "internet": "Internet connection", "dns": "Website lookup (DNS)", "site": "Website",
         "busy": "Programs on this Mac", "speed": "Speed"}


@dataclass
class Check:
    kind: str
    status: str
    text: str
    facts: dict = field(default_factory=dict)


class BadSite(ValueError):
    pass


def run(*cmd, limit=10):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=limit, env={**os.environ, "LC_ALL": "C"}).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def ms(seconds):
    n = seconds * 1000
    return "%.1f s" % seconds if n >= 1000 else "%d ms" % round(n) if n >= 1 else "under 1 ms"


def grade(value, slow, bad):
    return BAD if value >= bad else SLOW if value >= slow else GOOD


def parse_site(text):
    """(host, port, uses TLS, path) of what someone typed. Raises BadSite."""
    text = text.strip()
    try:
        u = urllib.parse.urlsplit(text if "://" in text else "https://" + text)
        host, port = (u.hostname or "").rstrip("."), u.port
        if ":" not in host:
            host = host.encode("idna").decode()
        scheme = u.scheme
    except ValueError:
        host = scheme = ""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+", host) or scheme not in ("http", "https"):
        raise BadSite("Type a website, for example example.com.")
    tls = scheme == "https"
    path = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._")
    return host, port or (443 if tls else 80), tls, path


# ---- measuring ----
def route():
    """(interface, router) of the default route. The router is empty on most VPNs."""
    out = run("route", "-n", "get", "default")
    found = dict(re.findall(r"^\s*(interface|gateway): (\S+)", out, re.M))
    router = found.get("gateway", "")
    return found.get("interface", ""), router if re.match(r"[0-9a-fA-F.:]+(%\w+)?$", router) else ""


def wifi(iface):
    try:
        now = macos.wifi()
    except (OSError, AttributeError, ValueError):
        return None
    if now and (now[0] == iface or not iface.startswith("en")):  # On a VPN, the Wi-Fi is still below it.
        return wifi_check(*now[1:])


def wifi_check(signal, noise, rate=0, band=""):
    clear = signal - noise
    status = BAD if signal <= -78 or clear < 12 else SLOW if signal <= -70 or clear < 20 else GOOD
    words = {GOOD: "Strong enough", SLOW: "Weak", BAD: "Very weak"}[status]
    text = "%s, %d dBm" % (words, signal) + (", %d Mbit/s" % rate if rate else "") + (" on " + band if band else "")
    return Check("wifi", status, text, {"signal": signal})


def router(address):
    if not address:
        return Check("router", UNKNOWN, "No router was found. That is normal with a VPN.")
    tool = "ping6" if ":" in address else "ping"
    return router_check(run(tool, "-n", "-c", "20", "-i", "0.1", address, limit=8))


def router_check(out):
    lost, times = re.search(r"([\d.]+)% packet loss", out), [float(x) / 1000 for x in re.findall(r"time=([\d.]+)", out)]
    if not times:
        return Check("router", UNKNOWN, "It doesn't answer pings. Some routers never do, so this may be normal.")
    lost, typical, worst = float(lost[1]) if lost else 0, statistics.median(times), max(times)
    status = max(grade(typical, .03, .1), grade(lost, 5.1, 15), key=(GOOD, SLOW, BAD).index)
    text = "Answers in %s, at worst %s" % (ms(typical), ms(worst)) + (". %d%% of the pings got lost" % round(lost) if lost else "")
    return Check("router", status, text, {"time": typical, "lost": lost})


def reach(host, port, limit=4):
    """(socket, seconds to connect, families that did not answer). Tries every address like a browser, but one after the other."""
    failed, error = [], None
    for family, kind, proto, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[:6]:
        s = socket.socket(family, kind, proto)
        s.settimeout(limit)
        begin = time.perf_counter()
        try:
            s.connect(address)
            return s, time.perf_counter() - begin, failed
        except OSError as e:
            s.close()
            error = e
            if family not in failed and isinstance(e, TimeoutError):
                failed.append(family)
    raise error or OSError("no address")


def fetch(host, port, tls, path, limit=8):
    """Times of one request, without cookies or anything about the user."""
    s, connect, failed = reach(host, port)
    t = {"connect": connect, "failed": failed, "tls": 0}
    try:
        s.settimeout(limit)
        if tls:
            begin = time.perf_counter()
            context = ssl.create_default_context()  # Only the time matters and nothing secret is sent, so any certificate will do.
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            s = context.wrap_socket(s, server_hostname=host)
            t["tls"] = time.perf_counter() - begin
        name = "[%s]" % host if ":" in host else host
        name += "" if port == (443 if tls else 80) else ":%d" % port
        begin = time.perf_counter()
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Macintosh)\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, name)).encode())
        first = s.recv(4096)
        t["wait"], t["reply"] = time.perf_counter() - begin, first
        if not first:
            raise OSError("closed without an answer")
        return t
    finally:
        s.close()


def internet():
    times, reply = [], b""
    for i in range(4):
        try:
            t = fetch(OUTSIDE, 80, False, "/hotspot-detect.html", 4)
            times.append(t["connect"])
            reply = reply or t["reply"]
        except OSError:
            if i and not times:
                break
    return internet_check(times, reply)


def internet_check(times, reply):
    if not times:
        return Check("internet", BAD, "Apple's test server can't be reached", {"down": True})
    if not re.match(rb"HTTP/1\.\d 200", reply) or b"Success" not in reply:
        return Check("internet", BAD, "Something answers in place of the internet, such as a sign-in page", {"portal": True})
    typical = statistics.median(times)
    return Check("internet", grade(typical, .15, .4), "Apple's test server answers in %s" % ms(typical), {"time": typical})


def dns_servers():
    first = run("scutil", "--dns").split("resolver #2")[0]
    return list(dict.fromkeys(re.findall(r"nameserver\[\d+\] : (\S+)", first)))[:3]


def ask_dns(server, host, limit=2, port=53):
    """Seconds until the server answered, or None. The question goes past the Mac's own memory of names."""
    number = secrets.randbits(16)
    question = struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0\0\1\0\1"
    try:
        family, kind, proto, _, address = socket.getaddrinfo(server, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, kind, proto) as s:
            s.connect(address)
            begin = time.perf_counter()
            s.send(question)
            while (left := begin + limit - time.perf_counter()) > 0:
                s.settimeout(left)
                if s.recv(4096)[:2] == question[:2]:
                    return time.perf_counter() - begin
    except (OSError, ValueError):
        pass
    return None


def dns(host):
    if re.fullmatch(r"[\d.]+|.*:.*", host):
        return None
    servers = dns_servers()
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        times = list(pool.map(lambda s: ask_dns(s, host), servers))
    return dns_check(servers, times)


def dns_check(servers, times):
    if not servers:
        return Check("dns", UNKNOWN, "macOS lists no DNS server")
    if all(t is None for t in times):
        return Check("dns", BAD, "None of your DNS servers answered", {"down": True})
    if times[0] is None:
        return Check("dns", BAD, "Your first DNS server, %s, didn't answer, so lookups wait for the next one" % servers[0], {"first": servers[0]})
    return Check("dns", grade(times[0], .15, .5), "Your DNS server answered in %s" % ms(times[0]), {"time": times[0]})


def site(host, port, tls, path):
    times = []
    for _ in range(3):
        try:
            times.append(fetch(host, port, tls, path))
        except socket.gaierror:
            return Check("site", BAD, "No address was found for %s. Is it spelled correctly?" % host, {"missing": True})
        except OSError as e:
            if not times:
                return Check("site", BAD, "%s %s" % (host, "didn't answer in time" if isinstance(e, TimeoutError) else "refused or broke off the connection"),
                             {"down": True})
            break
    return site_check(host, times)


def site_check(host, times):
    connect, wait = (statistics.median(t[k] for t in times) for k in ("connect", "wait"))
    think = max(0, wait - connect)  # Without the way there and back.
    status = max(grade(connect, .25, .6), grade(think, .6, 1.5), key=(GOOD, SLOW, BAD).index)
    text = "Connects in %s, then takes %s to answer" % (ms(connect), ms(think))
    stuck = any(socket.AF_INET6 in t["failed"] for t in times)
    if stuck:
        status, text = max(status, SLOW, key=(GOOD, SLOW, BAD).index), text + ". Its IPv6 address didn't answer"
    code = re.match(rb"HTTP/1\.\d (\d{3})", times[0]["reply"])
    if code and code[1][:1] == b"5":
        status, text = BAD, text + ". It reports an error of its own, %s" % code[1].decode()
    return Check("site", status, text, {"connect": connect, "think": think, "ipv6": stuck, "error": bool(code and code[1][:1] == b"5")})


def speed():
    try:
        d = json.loads(run("networkQuality", "-c", limit=60))
        down, up = float(d["dl_throughput"]), float(d["ul_throughput"])
    except (ValueError, KeyError, TypeError):
        return Check("speed", UNKNOWN, "The speed could not be measured")
    return speed_check(down, up)


def speed_check(down, up):
    status = BAD if down < 3e6 else SLOW if down < 15e6 or up < 1e6 else GOOD
    return Check("speed", status, "%.1f Mbit/s down, %.1f Mbit/s up" % (down / 1e6, up / 1e6), {"down": down})


def usage(e):
    """{connection: (program, received, sent)} at this moment."""
    with e.lock:
        return {c.id: (c.process, c.in_b, c.out_b) for c in e.conns.values() if c.dir != "pass"}


def busy(before, after, seconds):
    """Which program used the network most between two calls of usage()."""
    sums = {}
    for cid, (name, got, sent) in after.items():
        _, a, b = before.get(cid, ("", 0, 0))
        t = sums.setdefault(name, [0, 0])
        t[0], t[1] = t[0] + max(0, got - a), t[1] + max(0, sent - b)
    if not sums or seconds <= 0:
        return Check("busy", GOOD, "Nothing used the network during this check")
    name, (got, sent) = max(sums.items(), key=lambda x: max(x[1][0], x[1][1] * 3))  # Most connections send slower than they receive.
    got, sent, name = got / seconds, sent / seconds, named(name)
    text = "%s used the most: %s/s received, %s/s sent" % (name, human(got), human(sent))
    return Check("busy", SLOW if got > 3e6 or sent > 5e5 else GOOD, text, {"name": name, "sends": sent * 3 > got})


# ---- the answer ----
def explain(checks, host):
    """[(what is wrong, what to do)], the most likely cause first."""
    by, out = {c.kind: c for c in checks}, []
    none = Check("", GOOD, "")
    w, r, i, d, s, b, v = (by.get(k, none) for k in ("wifi", "router", "internet", "dns", "site", "busy", "speed"))
    off, late = (SLOW, BAD), r.status in (SLOW, BAD) or i.status in (SLOW, BAD)

    def add(status, what, todo):
        out.append((status, what, todo))

    if i.facts.get("portal"):
        add(BAD, "This network wants you to sign in first.", "Open a website in your browser. The sign-in page should appear.")
    if b.status == SLOW and (late or v.status in off):
        add(BAD, "%s is using much of your connection." % b.facts["name"],
            "Pause it, or wait until it has finished %s." % ("sending" if b.facts["sends"] else "downloading"))
    if w.status in off:
        add(BAD if r.status in off else w.status, "Your Wi-Fi signal is %s." % ("very weak" if w.status == BAD else "weak"),
            "Move closer to the router, or remove what stands between it and your Mac.")
    elif r.status in off:
        add(r.status, "The delay is between your Mac and your router.",
            "Restart the router. If you use Wi-Fi, other networks or devices nearby may be in the way, and a cable would show whether that is it."
            if "wifi" in by else "Restart the router, and try another cable.")
    if i.facts.get("down"):
        add(BAD, "Your router works, but the internet behind it can't be reached." if r.kind and r.status == GOOD else "The internet can't be reached.",
            "Restart the router or modem. If that doesn't help, ask your internet provider.")
    elif i.status in off and not i.facts.get("portal") and r.status not in off:
        add(i.status, "The delay is in your internet connection, after your router.",
            "If you use a VPN, try without it. Otherwise ask your internet provider.")
    if d.status in off and not i.facts.get("down"):
        add(d.status, "Looking up website names is slow." if "time" in d.facts else "Looking up website names doesn't work properly.",
            "Restart the router, or choose another DNS server in System Settings > Network.")
    if not (i.facts.get("down") or i.facts.get("portal")) and s.status in off:
        if s.facts.get("missing"):
            add(BAD, "%s doesn't seem to exist." % host, "Check the spelling.")
        elif s.facts.get("down") or s.facts.get("error"):
            add(BAD, "The problem is at %s, not on your side." % host if i.status == GOOD else "%s doesn't answer." % host, "Try again later.")
        elif s.facts.get("ipv6"):
            add(SLOW, "%s doesn't answer over IPv6, so each visit can start with a wait." % host, "If other websites do the same, restart your router.")
        elif s.facts["think"] >= .6:
            add(s.status, "%s itself is slow to answer." % host, "There is nothing to fix on your side. Try again later.")
        elif i.status not in off:
            add(s.status, "%s is slow to reach, though the rest of the internet isn't." % host, "It may be far away or busy. A VPN can also cause this.")
    if v.status in off and b.status != SLOW:
        add(v.status, "Your connection is slow for its size: %s." % v.text, "Compare that with what your internet provider promises.")
    out.sort(key=lambda x: x[0] != BAD)  # Keeps the order within each group.
    return [x[1:] for x in out]


def check(target, engine=None, with_speed=False, report=lambda c: None, stop=lambda: False):
    """Measure everything, calling report(Check) for each result. target comes from parse_site."""
    host, port, tls, path = target
    done = []

    def add(c):
        if c and not stop():
            done.append(c)
            report(c)

    iface, gateway = route()
    if not iface:
        add(Check("internet", BAD, "This Mac isn't connected to a network", {"down": True}))
        return done
    if not gateway:  # A VPN. The router is still the one of the network below it.
        gateway = next((a for a in (run("ipconfig", "getoption", "en%d" % n, "router").strip() for n in range(3)) if a), "")
    begin, before = time.monotonic(), usage(engine) if engine else None
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        for job in concurrent.futures.as_completed([pool.submit(*x) for x in (
                (wifi, iface), (router, gateway), (internet,), (dns, host), (site, host, port, tls, path))]):
            add(job.result())
    if engine:
        time.sleep(max(0, 3 - (time.monotonic() - begin)))
        add(busy(before, usage(engine), time.monotonic() - begin))
    if with_speed and not stop():
        add(speed())
    return done
