"""Live capture.

    reader process: reads raw frames from Scapy's BPF socket and keeps them until they are asked for (see reader.py)
    decode thread:  takes frames from the reader, summarises them and adds them to the engine
    process thread: asks macOS which program owns each connection (see programs.py)

The window never waits for these threads. It reads new packets from the engine on a timer.
"""
import fcntl
import os
import queue
import re
import struct
import subprocess
import sys
import threading
import time

from scapy.all import conf
from scapy.arch.bpf import supersocket
from scapy.arch.bpf.consts import BIOCGDLT
from scapy.error import Scapy_Exception
from scapy.interfaces import get_working_ifaces

from . import reader
from .capfile import CaptureFormatError, read_packets
from .engine import local_addresses
from .programs import Programs

# Scapy asks for 64 KB. A larger kernel buffer loses fewer packets during bursts.
supersocket.BPF_BUFFER_LENGTH = 512 * 1024


SSH = "/usr/bin/ssh"
# Bytes that wait to be decoded: a sixteenth of the memory, between 300 MB and 4 GB.
MAX_WAITING = max(300_000_000, min(4_000_000_000, os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 16))
READER = [sys.executable, "--read-packets"] if getattr(sys, "frozen", False) else [sys.executable, "-I", reader.__file__]


class CaptureError(Exception):
    pass


def remote_command(host, iface, port=22, sudo=False):
    """Command that runs tcpdump on another computer. Raises CaptureError.

    The far end reads this through a shell, so only plain characters are allowed.
    """
    host, iface = host.strip(), iface.strip()
    if not re.fullmatch(r"([A-Za-z0-9_][\w.-]*@)?[A-Za-z0-9][A-Za-z0-9.:_-]*", host, re.A):
        raise CaptureError("Write the computer as user@name, for example admin@192.168.1.10.")
    if not re.fullmatch(r"[A-Za-z0-9][\w.:-]*", iface, re.A):
        raise CaptureError("Write the name of a network interface, for example en0 or eth0.")
    if not 1 <= int(port) <= 65535:
        raise CaptureError("The SSH port must be from 1 to 65535.")
    # Without the last part, sending the packets here would itself be captured, over and over.
    far = "%stcpdump -i %s -U -n -s 0 -w - 'not tcp port 22 and not tcp port %d'" % ("sudo -n " if sudo else "", iface, port)
    return [SSH, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-p", str(int(port)), "--", host, far]


def interfaces():
    """[(name, description)], with the one used for internet traffic first."""
    ports = {}
    try:
        out = subprocess.run(["networksetup", "-listallhardwareports"], capture_output=True,
                             text=True, timeout=5).stdout
        ports = dict((dev, port) for port, dev in re.findall(r"Hardware Port: (.*)\nDevice: (\S+)", out))
    except (OSError, subprocess.SubprocessError):
        pass
    conf.ifaces.reload()
    conf.route.resync()
    default, found = str(conf.route.route("0.0.0.0")[0]), []
    for i in get_working_ifaces():
        kind = ports.get(i.name) or ("Loopback" if i.name.startswith("lo") else
                                     "VPN or tunnel" if i.name.startswith("utun") else "")
        ip = i.ip or ""
        found.append((i.name != default, not ip, i.name, ", ".join(x for x in (kind, ip) if x)))
    return [(name, note) for _, _, name, note in sorted(found)]


def has_access():
    return os.access("/dev/bpf0", os.R_OK | os.W_OK)


def access_command():
    """Command that shows the macOS password dialog and lets this user open the capture devices.

    macOS creates these devices one at a time as they are opened, so the script first makes sure
    there are several. macOS resets their ownership at the next restart.
    """
    script = ("i=0; while [ $i -lt 16 ]; do : < /dev/bpf$i; i=$((i+1)); done 2>/dev/null; "
              "/usr/sbin/chown %d /dev/bpf*" % os.getuid())
    return ["osascript", "-e", 'do shell script "%s" with prompt "Wavelength needs permission to capture '
            'network packets on this Mac." with administrator privileges' % script]


class Capture:
    def __init__(self, engine):
        self.engine = engine
        self.running, self.iface, self.error = False, "", ""
        self.dropped = self.kernel_dropped = 0
        self._stop, self._threads, self._far, self._child = threading.Event(), [], None, None
        self._hurry, self.skipped = False, 0

    def start_remote(self, command, label):
        """Capture on another computer. command writes a pcap stream to its output."""
        self.stop()
        try:
            self._far = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as e:
            raise CaptureError("Could not start ssh. %s" % e) from e
        self.engine.local = set()  # Its addresses are not known, so private ones count as its own network.
        self.engine.reset("live")
        self.iface, self.error, self.dropped, self.kernel_dropped = label, "", 0, 0
        self._stop, frames = threading.Event(), queue.Queue(maxsize=100_000)
        self.running, said = True, []
        self._threads = [threading.Thread(target=t, args=a, daemon=True, name=n) for t, a, n in (
            (self._read_far, (self._far, frames, self._stop, said), "remote capture"), (self._decode_far, (frames,), "decode"),
            (self._read_messages, (self._far.stderr, said), "messages"))]
        for t in self._threads:
            t.start()

    def _read_far(self, far, frames, stop, said):
        problem = ""
        try:
            for rec in read_packets(far.stdout):
                if stop.is_set():
                    break
                try:
                    frames.put_nowait(rec)
                except queue.Full:
                    self.dropped += 1
        except (CaptureFormatError, OSError, ValueError) as e:
            problem = str(e)
        finally:
            if not stop.is_set():  # The other side ended it.
                try:
                    far.wait(5)
                except subprocess.TimeoutExpired:
                    pass
                time.sleep(0.1)  # Lets the last message arrive.
                notes = [x for x in said if x and not x.startswith(("tcpdump: listening", "tcpdump: verbose", "Warning:"))]
                self.error = "The capture on %s ended. %s" % (self.iface, " ".join(notes[-3:]) or problem or "The connection was closed.")
            far.kill()
            far.wait()
            far.stdout.close()
            stop.set()
            frames.put(None)
            self.running = False

    @staticmethod
    def _read_messages(pipe, said):
        with pipe:
            for x in pipe:
                said.append(x.decode("utf-8", "replace").strip()[:300])
                del said[:-20]

    def _decode_far(self, frames):
        while (rec := frames.get()) is not None:
            self.engine.ingest(*rec, True)

    def start(self, iface, promiscuous):
        self.stop()
        try:
            sock = supersocket.L2bpfListenSocket(iface=iface, promisc=promiscuous)
        except (Scapy_Exception, OSError) as e:
            raise CaptureError("Could not open %s. %s" % (iface, e)) from e
        link = struct.unpack("I", fcntl.ioctl(sock.fileno(), BIOCGDLT, struct.pack("I", 0)))[0]
        link = {12: 101}.get(link, link)  # Raw IP has a different number in capture files.
        self.engine.local = local_addresses()
        self.engine.reset("live")
        self.iface, self.error, self.dropped, self.kernel_dropped = iface, "", 0, 0
        self._stop, self._hurry, self.skipped = threading.Event(), False, 0
        try:
            self._child = subprocess.Popen(READER + [str(x) for x in (sock.fileno(), sock.get_blen() or 65536, MAX_WAITING)], bufsize=1 << 20,
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=(sock.fileno(),))
        except OSError as e:
            sock.close()
            raise CaptureError("Could not start reading. %s" % e) from e
        self.running = True
        sys.setswitchinterval(0.0005)  # Python threads take turns. Short ones keep the window quick while packets are decoded.
        self._threads = [threading.Thread(target=t, args=a, daemon=True, name=n) for t, a, n in (
            (self._decode, (sock, link, self._child, self._stop), "decode"),
            (Programs().run, (self.engine, self._stop), "processes"))]
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()
        if self._far:
            self._far.terminate()
            self._far = None
        if self._child:
            self._child.stdin.close()  # The reader sends what it still has, then ends.
            self._threads[0].join(5)
            self._hurry = True  # Too much is left. Only count the rest.
            self._child = None
        for t in self._threads[:2]:
            t.join(5)
        self._threads = []

    def _decode(self, sock, link, child, stop):
        problem, next_stats = "", 0
        try:
            while True:
                head = child.stdout.read(reader.HEAD.size)
                if len(head) < reader.HEAD.size:
                    problem = "The reader ended unexpectedly"
                    break
                size, lost = reader.HEAD.unpack(head)
                if size > reader.END:
                    problem = os.strerror(lost)
                    break
                self.dropped = lost + self.skipped
                if size == reader.END:
                    break
                frames = reader.split(child.stdout.read(size))
                if self._hurry:
                    self.skipped += len(frames)
                    continue
                for ts, data, length in frames:
                    self.engine.ingest(ts, link, data, length, True)
                if len(frames) > 100:
                    time.sleep(0.0002)  # Lets the window have its turn.
                if time.monotonic() > next_stats:
                    next_stats = time.monotonic() + 1
                    self.kernel_dropped = sock.get_stats()[1] or 0
            self.kernel_dropped = sock.get_stats()[1] or self.kernel_dropped
        except OSError as e:
            problem = e.strerror or str(e)
        finally:
            if problem and not stop.is_set():
                self.error = "Capture on %s stopped: %s." % (self.iface, problem)
            stop.set()
            child.kill()
            child.wait()
            child.stdout.close()
            sock.close()
            self.running = False
