"""Summaries for further application protocols. Used by decode.py, on every packet that it doesn't know itself.

Each function gets (bytes, start, end) and returns the Info text, or None if the data is something else.
Passwords are left out of the Info text, because it also appears in alerts and reports.
"""
import re
import struct

SMB2 = ("Negotiate", "Session setup", "Log off", "Connect to share", "Disconnect from share", "Open", "Close", "Flush", "Read",
        "Write", "Lock", "Control", "Cancel", "Echo", "List folder", "Change notify", "Query info", "Set info", "Oplock break")
MQTT = {1: "Connect", 2: "Connect reply", 3: "Publish", 4: "Publish reply", 5: "Publish received", 6: "Publish release",
        7: "Publish complete", 8: "Subscribe", 9: "Subscribe reply", 10: "Unsubscribe", 11: "Unsubscribe reply", 12: "Ping",
        13: "Ping reply", 14: "Disconnect", 15: "Authenticate"}
WIREGUARD = {1: ("Handshake start", 148), 2: ("Handshake reply", 92), 3: ("Cookie reply", 64), 4: ("Data", 32)}
OPENVPN = {3: "Soft reset", 4: "Control", 5: "Acknowledgment", 6: "Data", 7: "Client reset", 8: "Server reset", 9: "Data", 10: "Client reset"}
SNMP = {0xA0: "Get", 0xA1: "Get next", 0xA2: "Response", 0xA3: "Set", 0xA4: "Trap", 0xA5: "Get bulk", 0xA6: "Inform", 0xA7: "Trap"}
RADIUS = {1: "Access request", 2: "Access accept", 3: "Access reject", 4: "Accounting request", 5: "Accounting reply", 11: "Access challenge"}
DHCP6 = {1: "solicit", 2: "advertise", 3: "request", 4: "confirm", 5: "renew", 6: "rebind", 7: "reply", 8: "release", 9: "decline", 10: "reconfigure",
         11: "information request", 12: "relay forward", 13: "relay reply"}
LDAP = {0x60: "Sign in", 0x61: "Sign-in reply", 0x42: "Sign out", 0x63: "Search", 0x64: "Search result", 0x65: "Search done", 0x66: "Modify",
        0x67: "Modify reply", 0x68: "Add", 0x69: "Add reply", 0x4A: "Delete", 0x6B: "Delete reply", 0x77: "Extended request", 0x78: "Extended reply"}
TFTP = {1: "Read request", 2: "Write request", 3: "Data", 4: "Acknowledgment", 5: "Error", 6: "Options"}
IKE = {2: "Main mode", 4: "Aggressive mode", 5: "Informational", 32: "Quick mode", 34: "Start", 35: "Sign in", 36: "New tunnel", 37: "Informational"}
MAIL = re.compile(rb"(?:HELO|EHLO|LHLO|MAIL|RCPT|DATA|RSET|VRFY|NOOP|QUIT|STARTTLS|AUTH|BDAT)\b", re.I)
POP = re.compile(rb"(?:USER|PASS|APOP|AUTH|STAT|LIST|RETR|DELE|NOOP|RSET|QUIT|TOP|UIDL|CAPA|STLS)\b|\+OK|-ERR", re.I)
FTP = re.compile(rb"[A-Z]{3,4}(?: |\r|\n|$)|\d{3}[ -]", re.I)
IMAP = re.compile(rb"\S{1,32} [A-Z]+|\+ ", re.I)
RTSP = re.compile(rb"RTSP/1\.0 \d{3}|(?:DESCRIBE|SETUP|PLAY|PAUSE|TEARDOWN|OPTIONS|ANNOUNCE|RECORD|GET_PARAMETER|SET_PARAMETER) \S+ RTSP/1\.0")
SECRET = re.compile(r"((?:\S+ )?(?:PASS|APOP \S+|AUTH(?:ENTICATE)?(?: [\w-]+)?|LOGIN(?: \"[^\"]*\"| \S+)?|PLAIN|ACCT))\s+\S.*", re.I)
u16 = lambda b, i: b[i] << 8 | b[i + 1]


def line(b, i, end):
    raw = b[i:min(end, i + 400)].split(b"\n")[0].rstrip(b"\r")
    text = "".join(c if c.isprintable() else "." for c in raw.decode("utf-8", "replace"))
    return SECRET.sub(r"\1 (hidden)", text)


def smtp(b, i, end):
    if MAIL.match(b, i) or re.match(rb"\d{3}[ -]", b[i:i + 4]):
        return line(b, i, end)
    return "Mail or sign-in data, %d bytes" % (end - i)


def matching(pattern, other):
    return lambda b, i, end: line(b, i, end) if pattern.match(b, i, end) else "%s, %d bytes" % (other, end - i)


def telnet(b, i, end):
    if b[i] == 255:
        return "Options"
    return "%d characters" % (end - i)  # What is typed can be a password.


def smb(b, i, end):
    if b[i] != 0 or i + 16 > end:
        return None
    if b[i + 4:i + 8] == b"\xffSMB":
        return "SMB 1, command %d" % b[i + 8]
    if b[i + 4:i + 8] == b"\xfdSMB":
        return "Encrypted SMB 3 message"
    if b[i + 4:i + 8] != b"\xfeSMB":
        return None
    status, command = struct.unpack_from("<IH", b, i + 12)
    reply = b[i + 20] & 1
    name = SMB2[command] if command < len(SMB2) else "Command %d" % command
    return name + (" reply" + (", status 0x%08x" % status if status else "") if reply else "")


def rtsp(b, i, end):
    return line(b, i, end) if RTSP.match(b, i, end) else None


def mqtt(b, i, end):
    kind, n, at, shift = b[i] >> 4, 0, i + 1, 0
    if kind not in MQTT:
        return None
    while True:
        n |= (b[at] & 127) << shift
        at, shift = at + 1, shift + 7
        if not b[at - 1] & 128:
            break
        if shift > 21:
            return None
    if kind == 3:
        size = u16(b, at)
        return "Publish to %s" % line(b, at + 2, min(end, at + 2 + size))
    if kind == 1:
        return "Connect" if b[at + 2:at + 6] in (b"MQTT", b"MQIs") else None
    return MQTT[kind]


def rdp(b, i, end):
    return "Remote desktop, %d bytes" % (end - i) if b[i] == 3 and b[i + 1] == 0 and u16(b, i + 2) >= 7 else None


def _ber(b, i):
    """(tag, start of the value, end of the value)."""
    n, at = b[i + 1], i + 2
    if n & 128:
        size = n & 127
        if not 1 <= size <= 4:
            raise ValueError
        n, at = int.from_bytes(b[at:at + size], "big"), at + size
    return b[i], at, at + n


def ldap(b, i, end):
    tag, at, _ = _ber(b, i)
    if tag != 0x30:
        return None
    tag, _, stop = _ber(b, at)
    return LDAP.get(b[stop], "Operation 0x%02x" % b[stop]) if tag == 2 else None


def snmp(b, i, end):
    tag, at, _ = _ber(b, i)
    if tag != 0x30:
        return None
    tag, start, stop = _ber(b, at)
    version = int.from_bytes(b[start:stop], "big")
    if tag != 2 or version not in (0, 1, 3):
        return None
    if version == 3:
        return "Version 3"
    _, _, stop = _ber(b, stop)  # The community name works like a password.
    return "%s, version %s" % (SNMP.get(b[stop], "Message"), ("1", "2c")[version])


def wireguard(b, i, end):
    n = end - i
    if b[i] not in WIREGUARD or b[i + 1:i + 4] != b"\0\0\0":
        return None
    name, size = WIREGUARD[b[i]]
    if n != size if b[i] < 4 else n < size or n % 16:
        return None
    return "Keepalive" if n == 32 else name + (", %d bytes" % (n - 32) if b[i] == 4 else "")


def openvpn(b, i, end):
    return OPENVPN.get(b[i] >> 3)


def openvpn_tcp(b, i, end):
    return OPENVPN.get(b[i + 2] >> 3) if 0 < u16(b, i) else None


def ike(b, i, end):
    if end - i == 1 and b[i] == 255:
        return "NAT keepalive"
    if b[i:i + 4] == b"\0\0\0\0" and end - i >= 32:  # Marks IKE on port 4500, where everything else is ESP.
        i += 4
    elif end - i < 28 or b[i + 17] not in (0x10, 0x20):
        return "Encrypted tunnel data (ESP)" if end - i > 16 else None
    if b[i + 17] not in (0x10, 0x20):
        return None
    return "%s, version %d" % (IKE.get(b[i + 18], "Exchange %d" % b[i + 18]), b[i + 17] >> 4)


def tftp(b, i, end):
    kind = u16(b, i)
    if kind not in TFTP:
        return None
    return TFTP[kind] + (" for " + line(b[i + 2:end].split(b"\0")[0], 0, 400) if kind < 3 else " %d" % u16(b, i + 2) if kind < 5 else "")


def syslog(b, i, end):
    return line(b, i, end) if re.match(rb"<\d{1,3}>", b[i:i + 5]) else None


def radius(b, i, end):
    return RADIUS.get(b[i]) if u16(b, i + 2) == end - i else None


def netbios(b, i, end):
    if end - i < 50 or b[i + 12] != 32:
        return None
    raw = bytes((b[k] - 65) << 4 | (b[k + 1] - 65) & 15 for k in range(i + 13, i + 45, 2) if 65 <= b[k] < 81)
    return ("Response for " if b[i + 2] & 128 else "Query for ") + line(raw[:15].rstrip(), 0, 15)


def netbios_data(b, i, end):
    return "Message" if 0x10 <= b[i] <= 0x12 and end - i > 82 else None


def dhcp6(b, i, end):
    return "DHCPv6 " + DHCP6[b[i]] if b[i] in DHCP6 else None


TCP = {25: ("SMTP", smtp), 587: ("SMTP", smtp), 2525: ("SMTP", smtp), 110: ("POP3", matching(POP, "Mail")),
       143: ("IMAP", matching(IMAP, "Mail")), 21: ("FTP", matching(FTP, "Data")), 23: ("Telnet", telnet), 445: ("SMB", smb), 139: ("SMB", smb),
       554: ("RTSP", rtsp), 8554: ("RTSP", rtsp), 1883: ("MQTT", mqtt), 3389: ("RDP", rdp), 389: ("LDAP", ldap), 1194: ("OpenVPN", openvpn_tcp), 161: ("SNMP", snmp)}
UDP = {161: ("SNMP", snmp), 162: ("SNMP", snmp), 1194: ("OpenVPN", openvpn), 500: ("IKE", ike), 4500: ("IKE", ike), 69: ("TFTP", tftp),
       514: ("Syslog", syslog), 1812: ("RADIUS", radius), 1813: ("RADIUS", radius), 1645: ("RADIUS", radius), 1646: ("RADIUS", radius), 3799: ("RADIUS", radius),
       137: ("NetBIOS", netbios), 138: ("NetBIOS", netbios_data), 546: ("DHCP", dhcp6), 547: ("DHCP", dhcp6), 51820: ("WireGuard", wireguard)}
NAMES = {name.lower() for table in (TCP, UDP) for name, _ in table.values()}
TEXT = {"SMTP", "POP3", "IMAP", "FTP", "RTSP", "Syslog", "HTTP"}


def find(table, sport, dport, b, i, end):
    """(protocol, Info text) or None."""
    hit = table.get(dport) or table.get(sport)
    if hit:
        text = hit[1](b, i, end)
        if text is not None:
            return hit[0], text
    # WireGuard uses any port, but its handshakes have an exact size and form.
    if table is UDP and b[i] in (1, 2) and end - i in (148, 92):
        text = wireguard(b, i, end)
        if text:
            return "WireGuard", text
    return None
