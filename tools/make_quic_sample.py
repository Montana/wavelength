"""Makes tests/data/quic.json.gz with aioquic (pip install aioquic), so the tests check against someone else's QUIC.

Both ends run in memory. Nothing is sent, and the file holds no addresses.
"""
import base64
import datetime
import gzip
import io
import json
import os
import random

import pylsqpack
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.tls import CipherSuite
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

PAGE = b"""<!doctype html>
<html lang="en">
<head>
  <title>Harbor weather</title>
</head>
<body>
  <h1>Harbor weather</h1>
  <p>Today: sunny, 21 degrees, light wind from the west.</p>
  <p>Tomorrow: cloudy, 18 degrees, rain in the evening.</p>
  <p>High tide: 14:20. Low tide: 20:35.</p>
</body>
</html>
"""
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "data", "quic.json.gz")


def certificate():
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "www.example.com")])
    now = datetime.datetime(2026, 1, 1)
    return key, x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1) \
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(9999)).sign(key, hashes.SHA256())


def session(suite, version, update=False, seed=1):
    key, cert = certificate()
    log, r, now, wire = io.StringIO(), random.Random(seed), 0.0, []
    c = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="www.example.com", secrets_log_file=log, cipher_suites=[suite],
                          verify_mode=0, original_version=version, supported_versions=[version])
    s = QuicConfiguration(is_client=False, alpn_protocols=["h3"], certificate=cert, private_key=key, supported_versions=[version])
    client = QuicConnection(configuration=c)
    client.connect(("server", 1), now=now)
    server = QuicConnection(configuration=s, original_destination_connection_id=client.original_destination_connection_id)
    ends, http, got = {"out": client, "in": server}, {}, {}

    def turn():
        nonlocal now
        for way, other in (("out", "in"), ("in", "out")):
            batch = [d for d, _ in ends[way].datagrams_to_send(now=now)]
            for d in batch:
                wire.append([way, base64.b64encode(d).decode()])
                ends[other].receive_datagram(d, ("client" if way == "out" else "server", 1), now=now)
            now += 0.01
            while (e := ends[other].next_event()) is not None:
                for h in http[other].handle_event(e) if other in http else ():
                    m = got.setdefault("%s %d" % (way, h.stream_id), [{}, b""])
                    if isinstance(h, HeadersReceived):
                        m[0].update((k.decode(), v.decode()) for k, v in h.headers)
                    elif isinstance(h, DataReceived):
                        m[1] += h.data

    for _ in range(4):
        turn()
    http.update({w: H3Connection(q) for w, q in ends.items()})
    for _ in range(3):
        turn()
    for n in range(6):
        i = client.get_next_available_stream_id()
        body = r.randbytes(300) if n == 2 else b""
        http["out"].send_headers(i, [(b":method", b"POST" if body else b"GET"), (b":scheme", b"https"), (b":authority", b"www.example.com"),
                                     (b":path", b"/page/%d" % n), (b"user-agent", b"sample/1.0"), (b"x-token", b"abc%d" % (n // 2))], not body)
        if body:
            http["out"].send_data(i, body, True)
        turn()
        page = gzip.compress(b"<p>line %d</p>\n" % n * 400, mtime=0) if n == 3 else PAGE if n == 0 else (b"<p>line %d</p>\n" % n) * (3000 if n == 4 else 30)
        http["in"].send_headers(i, [(b":status", b"200"), (b"content-type", b"text/html"), (b"server", b"sample"), (b"x-id", b"%d" % (n // 2))] +
                                ([(b"content-encoding", b"gzip")] if n == 3 else []))
        http["in"].send_data(i, page, True)
        for _ in range(12):
            turn()
        if update and n in (1, 3):
            (client if n == 1 else server).request_key_update()
    return {"wire": wire, "keys": log.getvalue(), "messages": {k: [h, base64.b64encode(b).decode()] for k, (h, b) in got.items()}}


def stored_headers():
    """Header blocks that refer to a table built up along the way."""
    a, b, out, r = pylsqpack.Encoder(), pylsqpack.Decoder(4096, 16), [], random.Random(9)
    first = a.apply_settings(4096, 16)
    for n in range(120):
        fields = [(b":status", b"200"), (b"server", b"sample"), (b"x-cache", r.choice((b"hit", b"miss", b"stale"))), (b"x-id", b"%d" % (n // 9))]
        table, block = a.encode(4 * n, fields)
        b.feed_encoder(table)
        ack, got = b.feed_header(4 * n, block)
        assert got == fields
        a.feed_decoder(ack)
        out.append([base64.b64encode(first + table).decode(), base64.b64encode(block).decode(), [[k.decode(), v.decode()] for k, v in fields]])
        first = b""
    return out


def main():
    a, b, c = CipherSuite.AES_128_GCM_SHA256, CipherSuite.AES_256_GCM_SHA384, CipherSuite.CHACHA20_POLY1305_SHA256
    out = {"aes128": session(a, 1), "aes256": session(b, 1, True), "chacha": session(c, 1, True), "version2": session(a, 0x6B3343CF, True)}
    print({k: (len(v["wire"]), len(v["messages"])) for k, v in out.items()})
    out["stored"] = stored_headers()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "wb") as f:
        f.write(gzip.compress(json.dumps(out).encode(), 9, mtime=0))
    print(os.path.getsize(OUT))


if __name__ == "__main__":
    main()
