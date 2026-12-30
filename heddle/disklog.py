"""Writes live traffic to pcap files, split by size, and deletes the oldest ones."""
import os
import re
import threading
import time

from . import store
from .capfile import Writer

DEFAULTS = {"on": False, "folder": os.path.join(store.FOLDER, "Logs"), "file_mb": 50, "total_mb": 1000, "days": 30}
OURS = re.compile(r"(?:wavelength|heddle)-\d{8}-\d{6}-[\w.]+-\d{4,}\.pcap")  # Nothing else is deleted. Heddle is the old name.
MB = 1_000_000


class LogError(ValueError):
    pass


def clean(raw):
    """Check log settings and return them in their stored form. Raises LogError."""
    s = {**DEFAULTS, **{k: v for k, v in dict(raw or {}).items() if k in DEFAULTS}}
    try:
        s["file_mb"], s["total_mb"], s["days"] = int(s["file_mb"]), int(s["total_mb"]), int(s["days"])
    except (TypeError, ValueError):
        raise LogError("The log limits must be whole numbers.")
    s["on"], s["folder"] = bool(s["on"]), str(s["folder"]).strip()
    if not os.path.isabs(s["folder"]):
        raise LogError("Choose a folder for the log files.")
    if not 1 <= s["file_mb"] <= 100_000 or not 0 <= s["days"] <= 3650:
        raise LogError("The log limits are out of range.")
    if s["total_mb"] < 2 * s["file_mb"]:
        raise LogError("The total must be at least twice the size of one file.")
    return s


class DiskLog:
    """write() runs on the decode thread, between begin() and end()."""

    def __init__(self, settings=None):
        self.settings = clean(settings)
        self.problem, self.path, self.active, self.complete = "", "", False, False
        self.written, self.files = 0, 0
        self._file, self._lock = None, threading.RLock()

    def begin(self, iface, now=False):
        """Get ready for a new capture. The first packet opens the first file.

        now: an alarm starts the log in the middle of a capture, even if logging is off.
        """
        self.end()
        self.problem, self.path, self.written, self.files = "", "", 0, 0
        self.iface = re.sub(r"[^\w.]", "_", iface) or "capture"
        self.stamp, self.mine = time.strftime("%Y%m%d-%H%M%S"), set()
        self.limit, self.next_flush, self.next_sweep = self.settings["file_mb"] * MB, 0, 0
        self.complete = self.settings["on"] and not now  # Every packet so far is on disk.
        self.active = self.settings["on"] or now

    def end(self):
        with self._lock:
            self.active = False
            self._close()

    def _close(self):
        f, self._file = self._file, None
        if f:
            try:
                f.close()
            except OSError as e:
                self._fail(e)

    def _fail(self, e):
        self.active = self.complete = False
        self.problem = "Wavelength stopped logging to disk. %s" % (e.strerror or e)
        f, self._file = self._file, None
        if f:
            try:
                f.close()
            except OSError:
                pass

    def write(self, p):
        with self._lock:
            if self.active:
                self._write(p)

    def _write(self, p):
        try:
            size = 16 + len(p.data)
            if self._file is None or self.size + size > self.limit and self.size > 24:
                self._next(p.link)
            if not self._writer.write(p.ts, p.link, p.data, p.length):
                self.complete = False
                return
            self.size += size
            self.written += size
            now = time.monotonic()
            if now > self.next_flush:
                self._file.flush()
                self.next_flush = now + 1
            if now > self.next_sweep:
                self.sweep()
                self.next_sweep = now + 3600
        except OSError as e:
            self._fail(e)

    def _next(self, link):
        self._close()
        if not self.active:  # Closing the last file failed.
            raise OSError(self.problem)
        folder = self.settings["folder"]
        os.makedirs(folder, mode=0o700, exist_ok=True)
        while True:
            self.files += 1
            path = os.path.join(folder, "wavelength-%s-%s-%04d.pcap" % (self.stamp, self.iface, self.files))
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        self._file, self.path, self.size = os.fdopen(fd, "wb"), path, 24
        self.mine.add(path)
        self._writer = Writer(self._file, link)
        self.sweep()

    def sweep(self):
        """Delete the oldest log files until the limits hold, leaving room for the current file."""
        s, found = self.settings, []
        with os.scandir(s["folder"]) as entries:
            for x in entries:
                if OURS.fullmatch(x.name) and x.path != self.path and x.is_file(follow_symlinks=False):
                    info = x.stat(follow_symlinks=False)
                    found.append((info.st_mtime, x.path, info.st_size))
        room = s["total_mb"] * MB - self.limit - sum(size for _, _, size in found)
        oldest = time.time() - s["days"] * 86400 if s["days"] else 0
        for when, path, size in sorted(found):
            if room >= 0 and when >= oldest:
                break
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            room += size
            if path in self.mine:
                self.complete = False
