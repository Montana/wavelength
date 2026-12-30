"""Makes wavelength/geo.bin, the offline country and network owner data. Run it for newer data:

    .venv/bin/python tools/make_geo.py                         downloads this month's lists
    .venv/bin/python tools/make_geo.py country.csv.gz asn.csv.gz 2026-12

The lists are DB-IP's free ones (https://db-ip.com), licensed under CC BY 4.0.
"""
import array
import csv
import gzip
import io
import ipaddress
import json
import os
import struct
import sys
import time
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from PySide6.QtCore import QLocale  # noqa: E402

from wavelength.geo import MAGIC, PATH, Geo  # noqa: E402

URL = "https://download.db-ip.com/free/dbip-%s-lite-%s.csv.gz"


def fetch(kind, month):
    ask = urllib.request.Request(URL % (kind, month), headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(ask, timeout=120) as r:
        return r.read()


def country(code):
    if code in ("", "ZZ"):
        return ["", ""]
    land = QLocale.codeToTerritory(code)
    return [code, QLocale.territoryToString(land) if land != QLocale.Country.AnyTerritory else code]


def ranges(raw, value):
    """{4: [(start, end, value)], 6: ...} with IPv6 cut to the upper 64 bits."""
    out = {4: [], 6: []}
    for row in csv.reader(io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(raw)), "utf-8")):
        a, b = ipaddress.ip_address(row[0]), ipaddress.ip_address(row[1])
        cut = 0 if a.version == 4 else 64
        out[a.version].append((int(a) >> cut, int(b) >> cut, value(row)))
    return out


def flatten(items, top):
    """Range starts and values, with value 0 in the gaps and equal neighbors joined."""
    starts, values, at = [], [], 0

    def put(start, v):
        if starts and starts[-1] == start:  # Several ranges inside one /64: the last one wins.
            starts.pop()
            values.pop()
        if not values or values[-1] != v:
            starts.append(start)
            values.append(v)

    for a, b, v in sorted(items, key=lambda r: r[0]):
        if a > at:
            put(at, 0)
        put(a, v)
        at = max(at, b + 1)
    if at <= top:
        put(at, 0)
    return starts, values


def main():
    if len(sys.argv) == 4:
        with open(sys.argv[1], "rb") as c, open(sys.argv[2], "rb") as o:
            lists, month = (c.read(), o.read()), sys.argv[3]
    else:
        month = time.strftime("%Y-%m")
        lists = [fetch(k, month) for k in ("country", "asn")]
    countries, owners, index = [["", ""]], [[0, ""]], {}

    def number(table, key, make):
        if key not in index:
            index[key] = len(table)
            table.append(make())
        return index[key]

    land = ranges(lists[0], lambda r: 0 if r[2] == "ZZ" else number(countries, r[2], lambda: country(r[2])))
    owner = ranges(lists[1], lambda r: number(owners, (r[2], r[3]), lambda: [int(r[2]), r[3]]))
    arrays, blob = [], b""
    for name, data, kind in (("c", land, "H"), ("o", owner, "I")):
        for v, key, top in ((4, "I", 2 ** 32 - 1), (6, "Q", 2 ** 64 - 1)):
            starts, values = flatten(data[v], top)
            for label, code, items in ((name + str(v), key, starts), (name + str(v) + "v", kind, values)):
                a = array.array(code, items)
                if sys.byteorder == "big":
                    a.byteswap()
                arrays.append([label, code, len(a)])
                blob += a.tobytes()
    head = json.dumps({"date": month, "countries": countries, "owners": owners, "arrays": arrays}).encode()
    tmp = PATH + ".tmp"
    with open(tmp, "wb") as f:
        f.write(MAGIC + zlib.compress(struct.pack("<I", len(head)) + head + blob, 9))
    test = Geo(tmp)
    if "Google" not in test.find("8.8.8.8").owner or not test.find("2001:4860:4860::8888").code:
        raise SystemExit("The new data failed its check. " + test.problem)
    os.replace(tmp, PATH)
    print("%s: %d countries, %d owners, %.1f MB" % (month, len(countries) - 1, len(owners) - 1, os.path.getsize(PATH) / 1e6))


if __name__ == "__main__":
    main()
