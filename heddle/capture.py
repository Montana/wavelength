"""Live capture.

    capture thread: reads raw frames from Scapy's BPF socket and queues them, nothing else
    decode thread:  takes frames off the queue, summarises them and adds them to the engine
    process thread: every two seconds, asks macOS which program owns each connection

The window never waits for these threads. It reads new packets from the engine on a timer.
"""
import ctypes
import fcntl
import os
import queue
import re
import select
import struct
import subprocess
import threading
import time

from scapy.all import conf
from scapy.arch.bpf import supersocket
from scapy.arch.bpf.consts import BIOCGDLT
from scapy.error import Scapy_Exception
from scapy.interfaces import get_working_ifaces

from .capfile import CaptureFormatError, read_packets
from .engine import local_addresses, parse_nettop

# Scapy asks for 64 KB. A larger kernel buffer loses fewer packets during bursts.
supersocket.BPF_BUFFER_LENGTH = 512 * 1024
HEADER = supersocket.bpf_hdr
HEADER_LEN = ctypes.sizeof(HEADER)


SSH = "/usr/bin/ssh"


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


def split_frames(buf):
    """Split one BPF read into (timestamp, data, original length)."""
    out, i = [], 0
    while i + HEADER_LEN <= len(buf):
        h = HEADER.from_buffer_copy(buf, i)
        if h.bh_hdrlen < 18:
            break
        start = i + h.bh_hdrlen
        out.append((h.bh_tstamp.tv_sec + h.bh_tstamp.tv_usec * 1e-6,
                    bytes(buf[start:start + h.bh_caplen]), h.bh_datalen))
        i += (h.bh_hdrlen + h.bh_caplen + 3) & ~3
    return out


class Capture:
    def __init__(self, engine):
        self.engine = engine
        self.running, self.iface, self.error = False, "", ""
        self.dropped = self.kernel_dropped = 0
        self._stop, self._threads, self._far = threading.Event(), [], None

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
        self._stop, frames = threading.Event(), queue.Queue(maxsize=4000)
        self.running = True
        self._threads = [threading.Thread(target=t, args=a, daemon=True, name=n) for t, a, n in (
            (self._read, (sock, frames, self._stop), "capture"),
            (self._decode, (link, frames), "decode"),
            (self._processes, (self._stop,), "processes"))]
        for t in self._threads:
            t.start()

    def stop(self):
        self._stop.set()
        if self._far:
            self._far.terminate()
            self._far = None
        for t in self._threads[:2]:
            t.join(5)
        self._threads = []

    def _read(self, sock, frames, stop):
        size, next_stats = sock.get_blen() or 65536, 0
        try:
            while not stop.is_set():
                if select.select([sock.fileno()], [], [], 0.2)[0]:
                    batch = split_frames(os.read(sock.fileno(), size))
                    try:
                        frames.put_nowait(batch)
                    except queue.Full:  # Decoding has fallen behind. Count the loss and go on.
                        self.dropped += len(batch)
                if time.monotonic() > next_stats:
                    next_stats = time.monotonic() + 1
                    self.kernel_dropped = sock.get_stats()[1] or 0
        except OSError as e:
            self.error = "Capture on %s stopped: %s." % (self.iface, e.strerror or e)
        finally:
            stop.set()
            sock.close()
            frames.put(None)
            self.running = False

    def _decode(self, link, frames):
        while (batch := frames.get()) is not None:
            for ts, data, length in batch:
                self.engine.ingest(ts, link, data, length, True)

    def _processes(self, stop):
        while not stop.is_set():
            table = {}
            for mode, proto in (("tcp", "TCP"), ("udp", "UDP")):
                try:
                    r = subprocess.run(["nettop", "-n", "-x", "-L", "1", "-m", mode],
                                       capture_output=True, text=True, timeout=10, errors="replace")
                    parse_nettop(r.stdout, proto, table)
                except (OSError, subprocess.SubprocessError):
                    pass
            self.engine.set_processes(table)
            stop.wait(2)
