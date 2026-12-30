"""Finds out which program owns each connection, without administrator rights.

The kernel's own list of sockets takes well under a millisecond to read, so it is read 40 times a second. That catches
most connections that end before nettop would see them. nettop also knows connections that aren't ordinary sockets.
"""
import ctypes
import socket
import struct
import subprocess
import threading
import time

from .engine import parse_nettop

EVERY, NETTOP_EVERY, KEEP = 0.025, 2, 10  # Seconds.
SOCKET, PCB = 0x001, 0x010  # Kinds of record in the list.


def parse_sockets(b, proto):
    """[((proto, local port, remote address, remote port), process id)]."""
    out, i, pcb = [], (struct.unpack_from("I", b)[0] + 7) & ~7 if len(b) >= 4 else 0, None
    while i + 8 <= len(b):
        n, kind = struct.unpack_from("II", b, i)
        if n <= 24 or i + n > len(b):
            break
        if kind == PCB and n >= 80:
            pcb = i
        elif kind == SOCKET and n >= 76 and pcb is not None:
            rport, lport = struct.unpack_from(">HH", b, pcb + 16)
            raw, pid = b[pcb + 48:pcb + 64], struct.unpack_from("i", b, i + 68)[0]
            if b[pcb + 44] & 1 and raw[:10] == bytes(10):
                ip = socket.inet_ntop(socket.AF_INET, raw[12:])
            else:
                if raw[:2] == b"\xfe\x80":  # The kernel hides the interface number in here.
                    raw = raw[:2] + b"\0\0" + raw[4:]
                ip = socket.inet_ntop(socket.AF_INET6, raw)
            if lport and pid > 0:
                out.append(((proto, lport, ip, rport), pid))
            pcb = None
        i += (n + 7) & ~7
    return out


class Programs:
    def __init__(self):
        self.lib, self.names, self.seen, self.slow, self.changed, self.marks = None, {}, {}, {}, False, {}
        try:
            self.lib = ctypes.CDLL(None)
            self.lib.sysctlbyname, self.lib.proc_name
        except (OSError, AttributeError):
            self.lib = None

    def _list(self, name):
        if not self.lib:
            return b""
        size = ctypes.c_size_t(0)
        if self.lib.sysctlbyname(name, None, ctypes.byref(size), None, ctypes.c_size_t(0)):
            return b""
        size.value += 65536  # It can grow in between.
        b = ctypes.create_string_buffer(size.value)
        if self.lib.sysctlbyname(name, b, ctypes.byref(size), None, ctypes.c_size_t(0)):
            return b""
        return b.raw[:size.value]

    def name(self, pid, other=""):
        """The program's name. It is remembered, because the program may have ended since."""
        b = ctypes.create_string_buffer(256)
        if self.lib and self.lib.proc_name(pid, b, 256) > 0:
            self.names[pid] = b.value.decode("utf-8", "replace")
        return self.names.get(pid) or other

    def _nettop(self):
        table = {}
        for mode, proto in (("tcp", "TCP"), ("udp", "UDP")):
            try:
                r = subprocess.run(["nettop", "-n", "-x", "-L", "1", "-m", mode], capture_output=True, text=True, timeout=10, errors="replace")
                parse_nettop(r.stdout, proto, table)
            except (OSError, subprocess.SubprocessError):
                pass
        return {k: (self.name(pid, name), pid) for k, (name, pid) in table.items()}

    def read_fast(self):
        """Adds the sockets of this moment. Returns True if any are new."""
        now, new, names = time.monotonic(), False, {}
        for sysctl, proto in ((b"net.inet.tcp.pcblist_n", "TCP"), (b"net.inet.udp.pcblist_n", "UDP")):
            b = self._list(sysctl)
            mark = b[:24], now // 2  # The start holds a number that goes up with every new or closed socket.
            if mark == self.marks.get(proto):
                continue
            self.marks[proto] = mark
            for key, pid in parse_sockets(b, proto):
                if pid not in names:
                    names[pid] = self.name(pid)
                if names[pid]:
                    old = self.seen.get(key)
                    new = new or old is None or old[0][1] != pid
                    self.seen[key] = (names[pid], pid), now
        for key in [k for k, (_, t) in self.seen.items() if now - t > KEEP]:
            del self.seen[key]
        if len(self.names) > 5000:
            self.names.clear()
        return new

    def table(self):
        """What Engine.set_processes takes."""
        out = dict(self.slow)
        for (proto, lport, ip, rport), (who, _) in sorted(self.seen.items(), key=lambda x: x[1][1]):  # The newest wins.
            if rport:
                out[proto, lport, ip, rport] = who
            out[proto, lport] = who
        return out

    def run(self, engine, stop):
        def slowly():  # On its own thread, because it takes far longer than the list of sockets.
            while not stop.is_set():
                self.slow, self.changed = self._nettop(), True
                stop.wait(NETTOP_EVERY)

        threading.Thread(target=slowly, daemon=True, name="nettop").start()
        while not stop.is_set():
            changed, self.changed = self.changed, False
            if self.read_fast() or changed or engine.unowned:
                engine.set_processes(self.table())
            stop.wait(EVERY)
