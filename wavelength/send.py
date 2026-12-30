"""Builds, repairs and sends single packets, for testing."""
import errno
import fcntl
import os
import re
import select
import struct
import subprocess
import time

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, Padding, Raw, get_if_addr, get_if_hwaddr
from scapy.arch.bpf import supersocket
from scapy.arch.bpf.consts import BIOCGDLT
from scapy.error import Scapy_Exception

from . import reader
from .decode import dissect

MOST, SHORTEST = 1000, 10  # Packets at a time, and milliseconds between them. This is for testing, not for flooding a network.
LINKS = {0: 0, 108: 0, 1: 1, 12: 12, 101: 12}  # Numbers in capture files: numbers of macOS.
TEMPLATES = ("Ping the router", "Ask the router for a website's address (DNS)", "Ask who has the router's address (ARP)", "UDP packet to the router, port 9")


class SendError(Exception):
    pass


def parse_hex(text):
    clean = re.sub(r"[\s:]+", "", text)
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", clean, re.A):
        raise SendError("Use only pairs of the digits 0 to 9 and a to f.")
    if not clean:
        raise SendError("There is nothing to send.")
    return bytes.fromhex(clean)


def as_hex(data):
    return "\n".join(data[i:i + 16].hex(" ") for i in range(0, len(data), 16))


def repair(link, data):
    """The packet with lengths and checksums that fit its contents. Everything else stays as it is."""
    first = {0: 4, 1: 0, 12: 0}.get(LINKS.get(link))
    if first is None:
        return data
    head, rest = data[:first], data[first:]
    try:
        def parse():
            return Ether(rest) if link == 1 else (IPv6 if rest[0] >> 4 == 6 else IP)(rest)
        pkt = parse()
        # Bytes that were added at the end are contents. Only the zeros that fill up a short Ethernet frame are not.
        if Padding in pkt and not (link == 1 and len(rest) <= 60 and not any(pkt[Padding].load)):
            for kind, at, less in ((IP, 2, 0), (IPv6, 4, 40), (UDP, 4, 0)):
                if kind in pkt:
                    size = len(pkt[kind].original)
                    at += len(rest) - size
                    rest = rest[:at] + struct.pack(">H", size - less) + rest[at + 2:]
                    pkt = parse()
        fill = pkt[Padding].load if Padding in pkt else b""
        layer = pkt
        while layer:
            if isinstance(layer, IP):
                layer.len = layer.chksum = None
                if layer.frag or layer.flags.MF:  # The checksum inside covers parts that are in other packets.
                    layer.payload = Raw(bytes(layer.original[layer.ihl * 4:]))
                    break
            elif isinstance(layer, IPv6):
                layer.plen = None
            elif isinstance(layer, (TCP, UDP, ICMP)) or "cksum" in layer.fields:
                if isinstance(layer, UDP):
                    layer.len = None
                if "cksum" in layer.fields:
                    layer.cksum = None
                else:
                    layer.chksum = None
                    size = len(layer.original) - len(layer.payload.original) if layer.payload else 0
                    if size:  # What is inside stays byte for byte.
                        layer.remove_payload()
                        layer.add_payload(Raw(layer.original[size:]))
                break
            layer = layer.payload
        out = bytes(pkt)
        return head + out + (fill if len(out) < len(rest) else b"")
    except Exception as e:  # Scapy raises many kinds for broken packets.
        raise SendError("The lengths and checksums can't be repaired, because the packet is damaged.") from e


def describe(link, data):
    d = dissect(link, data)
    way = "%s to %s" % (d.src, d.dst) if d.src else ""
    return ". ".join(x for x in ("%s, %d bytes" % (d.proto, len(data)), way, d.info) if x)


def hardware_address(iface, question, limit=2):
    """Who answers this ARP question. macOS hides its own list of these addresses from many apps."""
    s = open_device(iface)
    try:
        os.write(s.fileno(), question)
        end = time.monotonic() + limit
        while (left := end - time.monotonic()) > 0:
            if select.select([s.fileno()], [], [], left)[0]:
                for _, data, _ in reader.split(os.read(s.fileno(), s.get_blen())):
                    # An ARP answer from the address that was asked for.
                    if data[12:14] == b"\x08\x06" and data[20:22] == b"\0\2" and data[28:32] == question[38:42]:
                        return data[22:28].hex(":")
    except OSError as e:
        raise SendError("The router could not be asked for its hardware address. %s" % (e.strerror or e)) from e
    finally:
        s.close()
    raise SendError("The router did not say what its hardware address is.")


def open_device(iface):
    try:
        return supersocket.L2bpfSocket(iface=iface, promisc=False)
    except (Scapy_Exception, OSError, ValueError) as e:
        raise SendError("Could not open %s. %s" % (iface, e)) from e


def template(n, iface):
    """The bytes of one of TEMPLATES, from this Mac to its router."""
    def run(*cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return ""
    found = re.search(r"gateway: (\d+\.\d+\.\d+\.\d+)$", run("route", "-n", "get", "-ifscope", iface, "default"), re.M)
    if not found:
        raise SendError("No router was found on %s." % iface)
    router = found[1]
    try:
        mac, me = get_if_hwaddr(iface), get_if_addr(iface)
    except (Scapy_Exception, OSError, ValueError) as e:
        raise SendError("The addresses of %s are not known." % iface) from e
    if n == 2:
        return bytes(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=me, pdst=router))
    there = hardware_address(iface, bytes(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=mac, psrc=me, pdst=router)))
    ip = Ether(src=mac, dst=there) / IP(src=me, dst=router, ttl=64)
    ask = struct.pack(">6H", 0x5741, 0x0100, 1, 0, 0, 0) + b"\7example\3com\0\0\1\0\1"
    return bytes(ip / (ICMP(id=0x5741, seq=1) / Raw(b"Wavelength") if n == 0 else UDP(sport=53001, dport=53) / Raw(ask) if n == 1 else
                       UDP(sport=53001, dport=9) / Raw(b"Wavelength")))


def send(iface, link, data, count=1, pause=100, stop=lambda: False, sent=lambda n: None):
    """Send data count times. Returns how many packets macOS accepted."""
    count, pause = max(1, min(MOST, count)), max(SHORTEST, pause)
    s, n = open_device(iface), 0
    try:
        real = struct.unpack("I", fcntl.ioctl(s.fileno(), BIOCGDLT, struct.pack("I", 0)))[0]
        if LINKS.get(link) != real:
            raise SendError("This packet comes from another kind of network than %s, so it can't be sent there." % iface)
        for n in range(1, count + 1):
            if n > 1:
                end = time.monotonic() + pause / 1000
                while (left := end - time.monotonic()) > 0 and not stop():
                    time.sleep(min(left, .1))
            if stop():
                return n - 1
            os.write(s.fileno(), data)
            sent(n)
        return n
    except OSError as e:
        why = {errno.EMSGSIZE: "The packet is larger than %s allows." % iface, errno.EACCES: "macOS refused it."}.get(e.errno, e.strerror or str(e))
        raise SendError("Packet %d was not sent. %s" % (n, why)) from e
    finally:
        s.close()
