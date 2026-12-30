"""Searching, joining and splitting capture files, one packet at a time so that size doesn't matter."""
import collections
import heapq
import os

from . import capfile
from .engine import Engine
from .filters import compile_filter

MAX_FOUND = 100_000
KEEP = 2000  # Packets kept while searching. Filters look at one packet and its connection.
Found = collections.namedtuple("Found", "records counts problems full")


def about(path):
    """(size, time of the first packet or None, problem)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            for ts, *_ in capfile.read_packets(f):
                return size, ts, ""
        return size, None, "No packets"
    except (OSError, capfile.CaptureFormatError) as e:
        return 0, None, str(e)


def search(paths, text, stop=lambda: False, progress=lambda path: None):
    """Find the packets that match a filter in any number of files. Raises FilterError."""
    match = compile_filter(text) or (lambda p: True)
    records, counts, problems = [], {}, []
    for path in paths:
        engine, n = Engine(), 0
        progress(path)
        try:
            with open(path, "rb") as f:
                for i, rec in enumerate(capfile.read_packets(f)):
                    if i % 1000 == 0 and stop():
                        return Found(records, counts, problems, False)
                    engine.ingest(*rec, False)
                    if match(engine.packets[-1]):
                        n += 1
                        records.append(rec)
                        if len(records) >= MAX_FOUND:
                            counts[path] = n
                            return Found(records, counts, problems, True)
                    if len(engine.packets) > KEEP:
                        del engine.packets[:KEEP // 2]
        except (OSError, capfile.CaptureFormatError) as e:
            problems.append("%s: %s" % (os.path.basename(path), e))
        counts[path] = n
    return Found(records, counts, problems, False)


def _records(path):
    with open(path, "rb") as f:
        yield from capfile.read_packets(f)


def join(paths, target, stop=lambda: False):
    """Merge files by time into a new pcapng file. Returns the number of packets."""
    if any(os.path.exists(target) and os.path.samefile(p, target) for p in paths):
        raise OSError("Choose a new name. The joined file can't replace one of the files it is made from.")
    n, tmp = 0, target + ".part"
    try:
        with open(tmp, "wb") as f:
            w = capfile.NgWriter(f)
            for rec in heapq.merge(*map(_records, paths), key=lambda r: r[0]):
                if n % 1000 == 0 and stop():
                    return 0
                w.write(*rec)
                n += 1
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return n


def split(path, folder, limit, stop=lambda: False):
    """Cut a file into pcapng files of at most limit bytes. Existing files are never replaced."""
    base, made, f, size = os.path.splitext(os.path.basename(path))[0], [], None, 0
    try:
        for i, rec in enumerate(_records(path)):
            if i % 1000 == 0 and stop():
                break
            need = capfile.NgWriter.size(len(rec[2]))
            if f is None or size + need > limit and size > capfile.NgWriter.HEAD:
                if f:
                    f.close()
                name = os.path.join(folder, "%s-part%04d.pcapng" % (base, len(made) + 1))
                f = open(name, "xb")
                made.append(name)
                w, size = capfile.NgWriter(f), capfile.NgWriter.HEAD
            w.write(*rec)
            size += need
    finally:
        if f:
            f.close()
    return made
