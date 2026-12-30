"""Checks Wavelength's decoding against Wireshark's. Run with: .venv/bin/python tools/compare.py file.pcap …   (needs tshark)

It compares each packet's length, addresses, ports, TCP numbers, protocol, and names from DNS, TLS and QUIC.
"""
import collections
import io
import ipaddress
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from wavelength import capfile, engine  # noqa: E402

FIELDS = ("frame.number frame.len frame.protocols ip.src ip.dst ipv6.src ipv6.dst tcp.srcport tcp.dstport udp.srcport udp.dstport tcp.seq_raw tcp.ack_raw "
          "tcp.flags tcp.len tls.handshake.extensions_server_name udp.stream tcp.stream dns.qry.name").split()
# Wavelength's name: Wireshark's names for the same thing.
SAME = {"TLS": {"tls"}, "DNS": {"dns"}, "mDNS": {"mdns"}, "LLMNR": {"llmnr"}, "HTTP": {"http"}, "SSDP": {"ssdp"}, "QUIC": {"quic", "gquic"}, "DHCP": {"dhcp", "dhcpv6"},
        "NTP": {"ntp"}, "SSH": {"ssh"}, "STUN": {"stun", "classicstun"}, "ARP": {"arp"}, "ICMP": {"icmp"}, "ICMPv6": {"icmpv6"}, "IGMP": {"igmp"}, "SIP": {"sip"},
        "RTP": {"rtp"}, "RTCP": {"rtcp"}, "SMTP": {"smtp"}, "POP3": {"pop"}, "IMAP": {"imap"}, "FTP": {"ftp"}, "Telnet": {"telnet"}, "SMB": {"smb", "smb2", "nbss"},
        "RTSP": {"rtsp"}, "MQTT": {"mqtt"}, "RDP": {"rdp", "tpkt", "cotp"}, "LDAP": {"ldap"}, "SNMP": {"snmp"}, "OpenVPN": {"openvpn"}, "IKE": {"isakmp", "ike", "udpencap", "esp"},
        "TFTP": {"tftp"}, "Syslog": {"syslog"}, "RADIUS": {"radius"}, "NetBIOS": {"nbns", "nbdgm"}, "WireGuard": {"wg"},
        "PostgreSQL": {"pgsql"}, "MySQL": {"mysql", "mysqlx"}, "Redis": {"resp"}, "MongoDB": {"mongo"}, "TDS": {"tds"}, "Memcached": {"memcache"}, "AMQP": {"amqp"},
        "Kafka": {"kafka"}, "NATS": {"nats"}, "IRC": {"irc"}, "XMPP": {"xmpp"}, "AFP": {"dsi", "afp"}, "NFS": {"rpc", "nfs"}, "RPC": {"rpc", "portmap"}, "iSCSI": {"iscsi"},
        "VNC": {"vnc"}, "Kerberos": {"kerberos"}, "LPD": {"lpd"}, "rsync": {"rsync"}, "Git": {"git"}, "SOCKS": {"socks"}, "PPTP": {"pptp"},
        "BGP": {"bgp"}, "Modbus": {"mbtcp", "modbus"}, "Oracle": {"tns"}, "Cassandra": {"cql"}, "NATPMP": {"nat-pmp", "portcontrol"}, "WSD": {"wsdd", "xml"},
        "CoAP": {"coap"}, "L2TP": {"l2tp"}, "VXLAN": {"vxlan"}, "RIP": {"rip"}, "BACnet": {"bvlc"}, "NetFlow": {"cflow"}, "sFlow": {"sflow"}, "WOL": {"wol"},
        "HSRP": {"hsrp"}, "DTLS": {"dtls"}, "BitTorrent": {"bittorrent", "bt-dht"}, "DCERPC": {"dcerpc"}, "STP": {"stp"}, "CDP": {"cdp"}, "VRRP": {"vrrp"},
        "PIM": {"pim"}, "EIGRP": {"eigrp"}, "LACP": {"lacp", "slow"}, "PTP": {"ptp"}}
KNOWN = {theirs: ours for ours, names in SAME.items() for theirs in names if theirs != "xml"}


def tshark(raw):
    # One packet at a time, as Wavelength does it, without putting streams together first.
    cmd = ["tshark", "-n", "-r", "-", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f", "-o", "tcp.desegment_tcp_streams:FALSE",
           "-o", "ip.defragment:FALSE", "-o", "ipv6.defragment:FALSE"] + [x for f in FIELDS for x in ("-e", f)]
    try:
        r = subprocess.run(cmd, input=raw, capture_output=True, timeout=60)  # Some of Wireshark's own test files keep it busy forever.
    except subprocess.TimeoutExpired:
        return []
    return [dict(zip(FIELDS, x.split("\t"))) for x in r.stdout.decode("utf-8", "replace").splitlines()]


def address(text):
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def compare(raw):
    """(packets, Counter of differences, {difference: first packet number})."""
    e, theirs = engine.Engine(), tshark(raw)
    e.limit = 10 ** 9
    for rec in capfile.read_packets(io.BytesIO(raw)):
        e.ingest(*rec, False)
    diffs, first, streams = collections.Counter(), {}, {}

    def note(kind, p):
        diffs[kind] += 1
        first.setdefault(kind, p.no)

    if len(theirs) != len(e.packets):
        diffs["number of packets: %d here, %d there" % (len(e.packets), len(theirs))] += 1
    for p, t in zip(e.packets, theirs):
        names = t["frame.protocols"].split(":")
        if p.proto == "Unknown" and p.link not in (0, 1, 12, 101, 108, 113, 228, 229, 276):
            note("link type %d is not supported" % p.link, p)
            continue
        if "malformed" in p.info:
            note("malformed here, there " + names[-1], p)
        if p.length != int(t["frame.len"]):
            note("length", p)
        if "ipv4" in p.protos or "ipv6" in p.protos:
            six = names.index("ipv6") if "ipv6" in names else 99
            four = names.index("ip") if "ip" in names else 99
            v = "ipv6" if six < four or six == four and not t["ip.src"] else "ip"
            if (address(p.src), address(p.dst)) != (address(t[v + ".src"]), address(t[v + ".dst"])):
                note("addresses", p)
        elif "ip" in names or "ipv6" in names:
            note("IP not seen in " + ":".join(names[:4]), p)
        if "icmp" in names or "icmpv6" in names:
            continue  # These quote another packet, whose fields would be mixed in.
        kind = "tcp" if "tcp" in p.protos else "udp" if "udp" in p.protos else ""
        if kind and t[kind + ".srcport"]:
            if (str(p.sport), str(p.dport)) != (t[kind + ".srcport"], t[kind + ".dstport"]):
                note("ports", p)
        elif kind or t["tcp.srcport"] or t["udp.srcport"]:
            note("transport: %s here, there %s" % (kind or p.proto, ":".join(names[-3:])), p)
        if kind == "tcp" and t["tcp.seq_raw"]:
            if (p.seq, p.flags & 255) != (int(t["tcp.seq_raw"]), int(t["tcp.flags"], 16) & 255) or p.flags & 16 and p.ack != int(t["tcp.ack_raw"]):
                note("TCP numbers", p)
            if t["tcp.len"] and len(p.data) == p.length and p.end - p.pay != int(t["tcp.len"]):
                note("TCP data length", p)
        want = {KNOWN[n] for n in names if n in KNOWN}
        if p.proto in SAME and p.proto not in want:
            note("%s here, there %s" % (p.proto, names[-1]), p)
        elif p.proto in ("TCP", "UDP") and want and not (p.conn and p.conn.app in want):  # Later pieces of a stream are called TCP.
            note("%s there, %s here" % ("/".join(sorted(want)), p.proto), p)
        if p.conn and kind and t[kind + ".stream"]:
            s = streams.setdefault((kind, t[kind + ".stream"]), [p, ""])
            s[1] = s[1] or t["tls.handshake.extensions_server_name"]
    for p, name in streams.values():
        if name and p.conn.host.lower() != name.lower():
            note("server name %s" % ("missing" if not p.conn.host else "differs"), p)
    return len(e.packets), diffs, first


def main():
    total, everything = 0, collections.Counter()
    for path in sys.argv[1:]:
        with open(path, "rb") as f:
            raw = f.read()
        try:
            n, diffs, first = compare(raw)
        except capfile.CaptureFormatError as e:
            print("%s: not opened. %s" % (os.path.basename(path), e))
            continue
        total += n
        everything += diffs
        for kind, count in diffs.most_common():
            print("%s: %d× %s, first in packet %d" % (os.path.basename(path), count, kind, first.get(kind, 0)))
    print("%d packets compared, %d differences" % (total, sum(everything.values())))
    return bool(everything)


if __name__ == "__main__":
    sys.exit(main())
