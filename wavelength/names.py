"""Custom names for IP and MAC addresses."""
import ipaddress
import re

from . import store


def tidy(address):
    """The form in which packets show an address. Raises ValueError."""
    text = str(address).strip()
    if re.fullmatch(r"[0-9a-fA-F]{1,2}([:-][0-9a-fA-F]{1,2}){5}", text):
        return ":".join("%02x" % int(x, 16) for x in re.split("[:-]", text))
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError("“%s” is not an IP or MAC address." % text) from None


class Names:
    """The table is replaced, never changed, so other threads can read it without a lock."""

    def __init__(self):
        self.path, self.table, self.problem = None, {}, ""

    def open(self, path):
        self.path = path
        self.table, self.problem = store.load(path, self._clean, {})

    @staticmethod
    def _clean(raw):
        out = {}
        for address, name in raw.items():
            name = " ".join(str(name).split())[:80]
            if name:
                out[tidy(address)] = name
        return out

    def replace(self, table):
        """Raises ValueError or OSError, changing nothing."""
        table = self._clean(table)
        if self.path:
            store.save(self.path, table)
        self.table = table

    def set(self, address, name):
        self.replace({**self.table, tidy(address): name})

    def of(self, address):
        return self.table.get(address, "")

    def label(self, address):
        return self.table.get(address) or address

    def full(self, address):
        name = self.table.get(address)
        return "%s (%s)" % (name, address) if name else address


BOOK = Names()  # Shared by the table, the filters and the reports.
