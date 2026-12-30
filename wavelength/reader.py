"""Reads packets from macOS in a process of its own, so that nothing the window or the decoders do can hold it up.

Started by capture.py. It only uses the standard library, because it has to be running quickly.
Input:  the open capture device. Standard input closes when the capture should stop.
Output: for each read a header (size, packets given up so far) and the bytes as macOS delivered them. The size is END after
        the last one, or END + 1 when reading failed, and the second number is then the error.
"""
import collections
import os
import select
import signal
import struct
import sys
import threading

HEAD = struct.Struct("<IQ")
RECORD = struct.Struct("<IIIIH")  # Seconds, microseconds, stored length, real length, header length.
END = 0xFFFFFFF0


def split(buf):
    """Split one read into (timestamp, data, original length)."""
    out, i, last = [], 0, len(buf) - RECORD.size
    while i <= last:
        sec, usec, size, length, head = RECORD.unpack_from(buf, i)
        if head < 18:
            break
        start = i + head
        out.append((sec + usec * 1e-6, buf[start:start + size], length))
        i += (head + size + 3) & ~3
    return out


def send(data):
    data = memoryview(data)
    while data:
        data = data[os.write(1, data):]


class Reader:
    def __init__(self, fd, size, room):
        self.fd, self.size, self.room = fd, size, room
        self.ready, self.blocks, self.waiting = threading.Condition(), collections.deque(), 0
        self.lost, self.error, self.ended = 0, None, False

    def read(self):
        try:
            while True:
                able = select.select([self.fd, 0], [], [])[0]
                if self.fd in able:
                    raw = os.read(self.fd, self.size)
                    if raw:
                        self.keep(raw)
                if 0 in able:  # The other side closed it: stop.
                    break
        except OSError as e:
            self.error = e.errno or 0
        with self.ready:
            self.ended = True
            self.ready.notify()

    def keep(self, raw):
        if self.waiting + len(raw) > self.room:  # Decoding has fallen too far behind. Count the loss and go on.
            self.lost += len(split(raw))
            return
        with self.ready:
            self.blocks.append((self.lost, raw))
            self.waiting += len(raw)
            self.ready.notify()

    def write(self):
        while True:
            with self.ready:
                while not self.blocks and not self.ended:
                    self.ready.wait()
                some, size = [], 0
                while self.blocks and size < 1 << 20:
                    lost, raw = self.blocks.popleft()
                    some += HEAD.pack(len(raw), lost), raw
                    size += len(raw)
                self.waiting -= size
            if not some:
                break
            send(b"".join(some))
        send(HEAD.pack(END, self.lost) if self.error is None else HEAD.pack(END + 1, self.error))


def main(args):
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C in a terminal reaches this process too. The app stops it in order.
    r = Reader(*map(int, args))
    threading.Thread(target=r.read, daemon=True).start()
    try:
        r.write()
    except OSError:  # The app is gone.
        pass
    os._exit(0)


if __name__ == "__main__":
    main(sys.argv[1:])
