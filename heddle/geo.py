"""Offline country and network owner of an address, from geo.bin (made by tools/make_geo.py).

Data: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
"""
import array
import collections
import ipaddress
import json
import os
import struct
import sys
import threading
import zlib
from bisect import bisect_right

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "geo.bin")
CREDIT = "IP Geolocation by DB-IP"
CREDIT_URL = "https://db-ip.com"
MAGIC = b"HGEO1\n"
Place = collections.namedtuple("Place", "code country asn owner")
NOWHERE = Place("", "", 0, "")


class Geo:
    """Each table is a sorted list of range starts and, for each, the index of its value.

    IPv6 ranges use the upper 64 bits, which is as fine as networks are handed out.
    """

    def __init__(self, path=PATH):
        self.path, self.date, self.problem = path, "", ""
        self._tables, self._seen, self._lock = None, {}, threading.Lock()

    def load(self):
        with self._lock:
            if self._tables is not None:
                return
            tables = {}
            try:
                with open(self.path, "rb") as f:
                    if f.read(len(MAGIC)) != MAGIC:
                        raise ValueError("unknown format")
                    raw = zlib.decompress(f.read())
                n = struct.unpack_from("<I", raw)[0]
                head, at = json.loads(raw[4:4 + n]), 4 + n
                for name, kind, count in head["arrays"]:
                    a = array.array(kind)
                    size = count * a.itemsize
                    a.frombytes(raw[at:at + size])
                    if len(a) != count:
                        raise ValueError("cut short")
                    if sys.byteorder == "big":
                        a.byteswap()
                    tables[name], at = a, at + size
                self.countries, self.owners, self.date = head["countries"], head["owners"], head["date"]
            except (OSError, ValueError, KeyError, struct.error, zlib.error) as e:
                tables, self.problem = {}, "Country and owner data could not be read: %s" % e
            self._tables = tables

    def find(self, address):
        """Place of an address. Empty for private, unknown and non-IP addresses."""
        got = self._seen.get(address)
        if got is None:
            if self._tables is None:
                self.load()
            got = self._find(address) if self._tables else NOWHERE
            if len(self._seen) > 50000:
                self._seen.clear()
            self._seen[address] = got
        return got

    def _find(self, address):
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return NOWHERE
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast:
            return NOWHERE
        v, key = ("4", int(ip)) if ip.version == 4 else ("6", int(ip) >> 64)

        def pick(table):
            i = bisect_right(self._tables[table + v], key) - 1
            return self._tables[table + v + "v"][i] if i >= 0 else 0

        code, country = self.countries[pick("c")]
        asn, owner = self.owners[pick("o")]
        return Place(code, country, asn, owner)


GEO = Geo()
