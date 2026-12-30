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


# ---- databases and messages between programs. Only the kind of command is shown, never what it holds. ----
WORD = re.compile(rb"\s*([A-Za-z]{2,20})")
POSTGRES = {b"Q": "Query", b"P": "Prepare", b"B": "Bind", b"E": "Execute or error", b"D": "Row or describe", b"C": "Done or close", b"S": "Setting or sync",
            b"X": "Sign out", b"p": "Password (hidden)", b"R": "Sign-in", b"T": "Columns", b"Z": "Ready", b"K": "Session key", b"1": "Prepared", b"2": "Bound",
            b"N": "Notice", b"H": "Flush or copy", b"n": "No data", b"t": "Parameters", b"d": "Copied data", b"c": "Copy done"}
MYSQL = {1: "Sign out", 2: "Choose database", 3: "Query", 4: "List fields", 14: "Ping", 17: "Change user", 22: "Prepare", 23: "Execute", 25: "Close statement"}
MONGO = {1: "Reply", 2001: "Update", 2002: "Insert", 2004: "Query", 2005: "Get more", 2006: "Delete", 2012: "Compressed message", 2013: "Message"}
TDS = {1: "Query", 3: "Procedure call", 4: "Reply", 6: "Cancel", 7: "Bulk data", 14: "Transaction", 16: "Sign in", 18: "Before sign-in"}
MEMCACHED = re.compile(rb"(gets?|gats?|set|add|replace|append|prepend|cas|delete|incr|decr|touch|stats|version|flush_all|quit|VALUE|END|STORED|NOT_STORED|"
                       rb"EXISTS|NOT_FOUND|DELETED|TOUCHED|OK|ERROR|VERSION|STAT)(?=[ \r])")
AMQP = {(10, 10): "Start", (10, 11): "Sign in", (10, 30): "Tune", (10, 31): "Tuned", (10, 40): "Open", (10, 41): "Opened", (10, 50): "Close", (20, 10): "Open channel",
        (40, 10): "Declare exchange", (50, 10): "Declare queue", (50, 20): "Bind queue", (60, 20): "Consume", (60, 40): "Publish", (60, 60): "Deliver",
        (60, 70): "Get", (60, 80): "Acknowledge"}
KAFKA = {0: "Produce", 1: "Fetch", 2: "List offsets", 3: "Metadata", 8: "Commit offsets", 9: "Fetch offsets", 10: "Find coordinator", 11: "Join group",
         12: "Heartbeat", 13: "Leave group", 14: "Sync group", 17: "Sign-in method", 18: "Versions", 19: "Create topics", 20: "Delete topics", 36: "Sign in"}
NATS = re.compile(rb"(INFO|CONNECT|PUB|HPUB|SUB|UNSUB|MSG|HMSG|PING|PONG|\+OK|-ERR)(?=[ \r])", re.I)
IRC = re.compile(rb"(?::\S+ )?([A-Za-z]{3,12}|\d{3})(?=[ \r\n])")


def word(b, i, end):
    m = WORD.match(b, i, end)
    return ": " + m[1].decode().upper() if m else ""


def postgres(b, i, end):
    n = end - i
    if n == 1:
        return {83: "TLS accepted", 78: "TLS refused"}.get(b[i])
    if n >= 8 and struct.unpack_from(">I", b, i)[0] == n:
        code = struct.unpack_from(">I", b, i + 4)[0]
        if code >> 16 == 3:
            return "Connect"
        return {80877103: "Ask for TLS", 80877102: "Cancel", 80877104: "Ask for encryption"}.get(code)
    name = POSTGRES.get(bytes(b[i:i + 1]))
    if not name or not 4 <= struct.unpack_from(">I", b, i + 1)[0] < 1 << 28:
        return None
    if name == "Query":
        return name + word(b, i + 5, end)
    if name == "Prepare":
        return name + word(b, b.index(b"\0", i + 5, end) + 1, end)
    return name


def mysql(b, i, end):
    size, number = b[i] | b[i + 1] << 8 | b[i + 2] << 16, b[i + 3]
    if not size or size + 4 > end - i and size < 1000:
        return None
    if number:
        return "Reply or sign-in, %d bytes" % (end - i)
    if b[i + 4] == 10 and b[i + 5:i + 6].isdigit():
        return "Server version " + line(b[i + 5:end].split(b"\0")[0], 0, 60)
    name = MYSQL.get(b[i + 4])
    return name and name + (word(b, i + 5, end) if b[i + 4] in (3, 22) else "")


def redis(b, i, end):
    m = re.compile(rb"\*\d+\r\n\$\d+\r\n([A-Za-z.]{2,24})\r\n").match(b, i, end)
    if m:
        return "Command " + m[1].decode().upper()
    if not re.compile(rb"[*:$%~,_#(>]-?[\w.]*\r\n|[+-][^\r\n]*\r\n").match(b, i, end):
        return None
    return "Error reply" if b[i] == 45 else "Reply"


def mongo(b, i, end):
    size, _, answers, code = struct.unpack_from("<iiii", b, i)
    if size < 16 or code not in MONGO:
        return None
    if code == 2013 and not answers and b[i + 20] == 0:
        return "Command " + line(b[i + 26:i + 60].split(b"\0")[0], 0, 34)
    return "Reply" if answers else MONGO[code]


def tds(b, i, end):
    return TDS.get(b[i]) if b[i + 1] < 32 and 8 <= u16(b, i + 2) and end - i >= 8 else None


def memcached(b, i, end):
    if b[i] in (0x80, 0x81) and end - i >= 24:
        return "Request" if b[i] == 0x80 else "Reply"
    m = MEMCACHED.match(b, i, end)
    return m and m[1].decode()


def amqp(b, i, end):
    if b[i:i + 4] == b"AMQP":
        return "Version %d.%d.%d" % (b[i + 5], b[i + 6], b[i + 7])
    size = struct.unpack_from(">I", b, i + 3)[0]
    if b[i] not in (1, 2, 3, 8) or size > 1 << 24:
        return None
    if b[i] == 1:
        ids = u16(b, i + 7), u16(b, i + 9)
        return AMQP.get(ids, "Method %d.%d" % ids) if ids[0] in (10, 20, 30, 40, 50, 60, 85, 90) else None
    return {2: "Header", 3: "Contents", 8: "Heartbeat"}[b[i]]


def kafka(b, i, end):
    size, key, version = struct.unpack_from(">iHH", b, i)
    if size != end - i - 4 or size < 8:
        return None
    return KAFKA[key] + " request" if key in KAFKA and version < 20 and u16(b, i + 12) < 256 else "Reply"


def verb(pattern):
    def f(b, i, end):
        m = pattern.match(b, i, end)
        return m and m[1].decode().upper()
    return f


# ---- sharing, printing, screens and signing in ----
AFP = {1: "Close session", 2: "Command", 3: "Get status", 4: "Open session", 5: "Still there", 6: "Write", 8: "Notice"}
RPC = {100000: "Port list", 100003: "NFS", 100005: "Mount", 100021: "Lock", 100024: "Status", 100227: "Access list"}
NFS3 = ("Null", "Get attributes", "Set attributes", "Look up", "Access", "Read link", "Read", "Write", "Create", "Make folder", "Make link", "Make device",
        "Remove", "Remove folder", "Rename", "Link", "List folder", "List folder", "File system state", "File system details", "Path details", "Commit")
ISCSI = {0: "Ping", 1: "Command", 2: "Task", 3: "Sign in", 4: "Text", 5: "Data out", 6: "Sign out", 0x20: "Ping reply", 0x21: "Reply", 0x23: "Sign-in reply",
         0x24: "Text reply", 0x25: "Data in", 0x26: "Sign-out reply", 0x31: "Ready", 0x32: "Notice", 0x3F: "Reject"}
KERBEROS = {0x6A: "Sign-in request", 0x6B: "Sign-in reply", 0x6C: "Ticket request", 0x6D: "Ticket reply", 0x6E: "Service request", 0x6F: "Service reply", 0x7E: "Error"}
LPD = {1: "Print waiting jobs", 2: "Receive a job", 3: "Short list", 4: "Long list", 5: "Remove jobs"}


def afp(b, i, end):
    return AFP[b[i + 1]] + (" reply" if b[i] else "") if b[i] < 2 and b[i + 1] in AFP and end - i >= 16 else None


def rpc(tcp):
    def f(b, i, end):
        i += 4 * tcp
        kind = struct.unpack_from(">I", b, i + 4)[0]
        if kind == 1 and struct.unpack_from(">I", b, i + 8)[0] < 2:
            return "Reply"
        two, program, version, call = struct.unpack_from(">4I", b, i + 8)
        if kind or two != 2:
            return None
        name = "%s version %d" % (RPC.get(program, "Program %d" % program), version)
        return name + ", " + (NFS3[call] if program == 100003 and version == 3 and call < len(NFS3) else "call %d" % call)
    return f


def iscsi(b, i, end):
    return ISCSI.get(b[i] & 0x3F) if end - i >= 48 else None


def vnc(b, i, end):
    return line(b, i, end) if b[i:i + 4] == b"RFB " else "Screen sharing, %d bytes" % (end - i)


def kerberos(b, i, end):
    if end - i > 5 and struct.unpack_from(">I", b, i)[0] == end - i - 4:  # Over TCP, the length comes first.
        i += 4
    return KERBEROS.get(b[i]) if b[i + 1] >= 0x40 else None


def lpd(b, i, end):
    return LPD.get(b[i]) if b[end - 1] == 10 else None


def printing(b, i, end):
    return "Print data, %d bytes" % (end - i)


def rsync(b, i, end):
    return line(b, i, end) if b[i:i + 8] == b"@RSYNCD:" else None


def git(b, i, end):
    m = re.compile(rb"[0-9a-f]{4}(git-[a-z-]+ [^\0]*)\0").match(b, i, end)
    return m and line(m[1], 0, 200)


def socks(b, i, end):
    n = end - i
    if b[i] == 5:
        if n == 2 or n == 2 + b[i + 1]:
            return "Version 5, sign-in method"
        return {1: "Version 5, connect", 2: "Version 5, listen", 3: "Version 5, UDP"}.get(b[i + 1]) if n >= 10 and b[i + 2] == 0 else None
    return "Version 4, connect" if b[i] == 4 and b[i + 1] == 1 and n >= 9 and b[end - 1] == 0 else None


def xmpp(b, i, end):
    m = re.compile(rb"\s*(?:<\?xml[^>]*>\s*)?</?(?:\w+:)?(stream|message|presence|iq|starttls|proceed|auth|success|failure|features|r|a)\b").match(b, i, end)
    return m and {"r": "Ask for receipt", "a": "Receipt", "iq": "Question or answer"}.get(m[1].decode(), m[1].decode().capitalize())


# ---- the network itself, the home and industry ----
COAP = {0: "Empty", 1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH"}
BGP = {1: "Open", 2: "Update", 3: "Error", 4: "Keepalive", 5: "Refresh"}
MODBUS = {1: "Read coils", 2: "Read inputs", 3: "Read holding registers", 4: "Read input registers", 5: "Write coil", 6: "Write register", 15: "Write coils",
          16: "Write registers", 23: "Read and write registers", 43: "Read identification"}
DTLS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data"}
DTLS_STEPS = {1: "Client hello", 2: "Server hello", 3: "Verify request", 11: "Certificate", 12: "Server key exchange", 13: "Certificate request",
              14: "Server hello done", 15: "Certificate verify", 16: "Client key exchange"}


PTP = {0: "Sync", 1: "Delay request", 2: "Path delay request", 3: "Path delay reply", 8: "Follow-up", 9: "Delay reply", 10: "Path delay follow-up",
       11: "Announce", 12: "Signal", 13: "Management"}
DCERPC = {0: "Request", 2: "Reply", 3: "Error", 11: "Connect", 12: "Connected", 13: "Refused", 14: "Change", 15: "Changed", 16: "Sign in", 18: "Cancel"}
ORACLE = {1: "Connect", 2: "Accept", 3: "Acknowledge", 4: "Refuse", 5: "Redirect", 6: "Data", 9: "Cancel", 11: "Send again", 12: "Marker"}
CASSANDRA = {0: "Error", 1: "Start", 2: "Ready", 3: "Sign in", 5: "Options", 6: "Supported options", 7: "Query", 8: "Result", 9: "Prepare", 10: "Execute",
             11: "Register", 12: "Event", 13: "Batch", 14: "Sign-in question", 15: "Sign-in answer", 16: "Signed in"}


def nat_pmp(b, i, end):
    n, op = end - i, b[i + 1]
    if b[i] == 0 and n <= 16 and op & 127 < 3:
        name = ("public address", "UDP port", "TCP port")[op & 127]
        return ("Reply about " if op & 128 else "Ask for ") + name
    if b[i] == 2 and n >= 24 and op & 127 < 3:
        return ("Notice", "Open a port", "Open a port to one address")[op & 127] + (" reply" if op & 128 else "")
    return None


def wsd(b, i, end):
    m = re.compile(rb"discovery/(ProbeMatches|Probe|ResolveMatches|Resolve|Hello|Bye)\b").search(b, i, end)
    return m and m[1].decode()


def coap(b, i, end):
    code = b[i + 1]
    if b[i] >> 6 != 1 or b[i] & 15 > 8 or end - i < 4 or code >> 5 not in (0, 2, 4, 5):
        return None
    return COAP.get(code) if code < 32 else "Reply %d.%02d" % (code >> 5, code & 31)


def dtls(b, i, end):
    if b[i] not in DTLS or b[i + 1] != 0xFE or b[i + 2] not in (0xFF, 0xFD) or u16(b, i + 11) > end - i - 13:
        return None
    return DTLS_STEPS.get(b[i + 13], DTLS[22]) if b[i] == 22 and not u16(b, i + 3) else DTLS[b[i]]


def torrent(b, i, end):
    if b[i:i + 20] == b"\x13BitTorrent protocol":
        return "Handshake"
    m = re.compile(rb"d1:[aer].*1:y1:([qre])", re.S).match(b, i, end)
    return m and "Search for peers, " + {b"q": "question", b"r": "answer", b"e": "error"}[m[1]]


def l2tp(b, i, end):
    if b[i + 1] & 15 not in (2, 3):
        return None
    return "Control" if b[i] & 128 else "Tunnel data"


def pptp(b, i, end):
    return "Control message %d" % u16(b, i + 8) if b[i + 4:i + 8] == b"\x1a\x2b\x3c\x4d" else None


def vxlan(b, i, end):
    return "Network %d" % (b[i + 4] << 16 | b[i + 5] << 8 | b[i + 6]) if b[i] & 8 and end - i > 22 else None


def bgp(b, i, end):
    return BGP.get(b[i + 18]) if b[i:i + 16] == b"\xff" * 16 else None


def rip(b, i, end):
    return {1: "Request", 2: "Routes"}.get(b[i]) if b[i + 1] in (1, 2) and not u16(b, i + 2) and (end - i) % 20 == 4 else None


def modbus(b, i, end):
    if u16(b, i + 2) or u16(b, i + 4) != end - i - 6:
        return None
    name = MODBUS.get(b[i + 7] & 127)
    return name and name + (", error" if b[i + 7] & 128 else "")


def bacnet(b, i, end):
    return {0: "Result", 4: "Forwarded", 10: "Message", 11: "Broadcast"}.get(b[i + 1], "Function %d" % b[i + 1]) if b[i] == 0x81 and u16(b, i + 2) == end - i else None


def netflow(b, i, end):
    return "Version %d, %d records" % (u16(b, i), u16(b, i + 2)) if u16(b, i) in (5, 7, 9) else "IPFIX" if u16(b, i) == 10 and u16(b, i + 2) == end - i else None


def sflow(b, i, end):
    return "Version 5" if b[i:i + 4] == b"\0\0\0\5" else None


def ptp(b, i, end):
    return PTP.get(b[i] & 15) if b[i + 1] & 15 in (1, 2) and end - i >= 34 else None


def hsrp(b, i, end):
    return {0: "Hello", 1: "Take over", 2: "Resign"}.get(b[i + 1]) if b[i] == 0 and end - i >= 20 else "Version 2" if b[i] == 1 and b[i + 1] == 40 else None


def dcerpc(b, i, end):
    """Windows remote calls."""
    little = b[i + 4] >> 4 == 1
    size = b[i + 8] | b[i + 9] << 8 if little else u16(b, i + 8)
    if b[i + 1] > 1 or b[i + 4] & 15 > 1 or b[i + 5] > 3 or b[i + 6] or b[i + 7] or not 16 <= size or end - i < min(size, 500):
        return None
    return DCERPC.get(b[i + 2])


def oracle(b, i, end):
    return ORACLE.get(b[i + 4]) if end - i >= 8 and not b[i + 5] & 0xC0 and (u16(b, i) == end - i or not u16(b, i)) else None


def cassandra(b, i, end):
    return CASSANDRA.get(b[i + 4]) if 3 <= b[i] & 127 <= 5 and end - i >= 9 and struct.unpack_from(">I", b, i + 5)[0] < 1 << 28 else None


def wake(b, i, end):
    return "Wake %s" % b[i + 6:i + 12].hex(":") if end - i >= 102 and b[i:i + 6] == b"\xff" * 6 and b[i + 6:i + 12] * 2 == b[i + 12:i + 24] else None


TCP = {25: ("SMTP", smtp), 587: ("SMTP", smtp), 2525: ("SMTP", smtp), 110: ("POP3", matching(POP, "Mail")),
       143: ("IMAP", matching(IMAP, "Mail")), 21: ("FTP", matching(FTP, "Data")), 23: ("Telnet", telnet), 445: ("SMB", smb), 139: ("SMB", smb),
       554: ("RTSP", rtsp), 8554: ("RTSP", rtsp), 1883: ("MQTT", mqtt), 3389: ("RDP", rdp), 389: ("LDAP", ldap), 1194: ("OpenVPN", openvpn_tcp), 161: ("SNMP", snmp),
       5432: ("PostgreSQL", postgres), 3306: ("MySQL", mysql), 6379: ("Redis", redis), 27017: ("MongoDB", mongo), 1433: ("TDS", tds), 11211: ("Memcached", memcached),
       5672: ("AMQP", amqp), 9092: ("Kafka", kafka), 4222: ("NATS", verb(NATS)), 6667: ("IRC", verb(IRC)), 5222: ("XMPP", xmpp), 5269: ("XMPP", xmpp),
       548: ("AFP", afp), 2049: ("NFS", rpc(True)), 111: ("RPC", rpc(True)), 3260: ("iSCSI", iscsi), 5900: ("VNC", vnc), 88: ("Kerberos", kerberos),
       515: ("LPD", lpd), 9100: ("JetDirect", printing), 873: ("rsync", rsync), 9418: ("Git", git), 1080: ("SOCKS", socks), 1723: ("PPTP", pptp),
       179: ("BGP", bgp), 502: ("Modbus", modbus), 1521: ("Oracle", oracle), 9042: ("Cassandra", cassandra)}
UDP = {161: ("SNMP", snmp), 162: ("SNMP", snmp), 1194: ("OpenVPN", openvpn), 500: ("IKE", ike), 4500: ("IKE", ike), 69: ("TFTP", tftp),
       514: ("Syslog", syslog), 1812: ("RADIUS", radius), 1813: ("RADIUS", radius), 1645: ("RADIUS", radius), 1646: ("RADIUS", radius), 3799: ("RADIUS", radius),
       137: ("NetBIOS", netbios), 138: ("NetBIOS", netbios_data), 546: ("DHCP", dhcp6), 547: ("DHCP", dhcp6), 51820: ("WireGuard", wireguard),
       88: ("Kerberos", kerberos), 2049: ("NFS", rpc(False)), 111: ("RPC", rpc(False)), 5350: ("NATPMP", nat_pmp), 5351: ("NATPMP", nat_pmp), 3702: ("WSD", wsd),
       5683: ("CoAP", coap), 1701: ("L2TP", l2tp), 4789: ("VXLAN", vxlan), 520: ("RIP", rip), 47808: ("BACnet", bacnet), 2055: ("NetFlow", netflow),
       4739: ("NetFlow", netflow), 9995: ("NetFlow", netflow), 6343: ("sFlow", sflow), 7: ("WOL", wake), 9: ("WOL", wake), 1985: ("HSRP", hsrp), 319: ("PTP", ptp), 320: ("PTP", ptp), 11211: ("Memcached", memcached)}
# Recognized by their contents, on any port, or below TCP and UDP.
OTHERS = {"DCERPC", "DTLS", "BitTorrent", "STP", "CDP", "LACP", "PTP", "VRRP", "PIM", "EIGRP"}
NAMES = {name.lower() for table in (TCP, UDP) for name, _ in table.values()} | {name.lower() for name in OTHERS}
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
    first = b[i]
    if first == 82 and table is TCP and vnc(b, i, end)[:4] == "RFB ":
        return "VNC", line(b, i, end)
    if first == 0x13 and table is TCP or first == 0x64 and table is UDP:
        text = torrent(b, i, end)
        if text:
            return "BitTorrent", text
    if first == 5 and table is TCP and not hit and end - i >= 16:
        text = dcerpc(b, i, end)
        if text:
            return "DCERPC", text
    if 20 <= first <= 23 and table is UDP:  # Video calls in the browser use it.
        text = dtls(b, i, end)
        if text:
            return "DTLS", text
    return None
