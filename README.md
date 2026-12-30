# Wavelength

A packet analyzer for macOS, built with Scapy and PySide6. It was first called Heddle, and its code is still in the
`heddle` folder. Settings saved under the old name are taken over the first time Wavelength opens.

## The app

This is version 0.1, an early version. The source does not include a built app. To make one, run:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements-build.txt
    .venv/bin/python tools/make_app.py

This creates `Wavelength.app`, which opens with a double-click and works without this folder.

To change the logo, run `.venv/bin/python tools/make_logo.py picture.png`. Rebuild after that, or after changing the code:

    .venv/bin/pip install -r requirements-build.txt
    .venv/bin/python tools/make_app.py

To update the country and network owner data, run `.venv/bin/python tools/make_geo.py` and rebuild. It downloads
about 12 MB from db-ip.com. Wavelength itself never goes online.

The app is built for this Mac. Another Mac would block it, because it isn't signed with an Apple developer account.

## Install and run from source

You need Python 3.10 or later. macOS already includes libpcap and the capture devices.

    ./wavelength.command                # sets itself up the first time, then opens the window
    ./wavelength.command capture.pcap   # opens a file

By hand:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt
    .venv/bin/python -m heddle

| Package | Used for |
| --- | --- |
| scapy | Capture socket, interface list, full packet decoding |
| cryptography | Needed by Scapy's TLS decoder |
| PySide6_Essentials | The window (the small Qt package, without the web engine) |

To try it without capturing, choose File > Open sample capture. That traffic is invented.

## Permission to capture

macOS lets only root open `/dev/bpf*`. The first time you start a capture, Wavelength offers to make your account
the owner of those devices, and macOS asks for your password. Wavelength itself does not run as root.

You can also run it as `sudo .venv/bin/python -m heddle`, which skips that step. It is less safe, because the whole
app then handles untrusted packets as root, and the files you save belong to root.

With the first method, until you restart any program running under your account can then capture packets. To undo it sooner:

    sudo chown root /dev/bpf*

Only capture on networks you own or have permission to monitor.

## Using it

- **Filter** works on live traffic and on files: `443`, `192.168.1.20`, `tcp and not port 443`,
  `dns and text "example"`, `process Safari`, `out and size > 1000`. Hover over the box for more.
- **tcpdump-style filters** work too: `tcp dst port 443 && !(net 10.0.0.0/8)`. Byte tests such as `tcp[13]` don't.
- **Follow stream**, or right-click a packet, to follow its TCP or UDP stream as text and hex, or to show one connection.
- **Click a field** to highlight its bytes, or click a byte to find its field.
- **Connections** groups sessions by address pair. Double-click a session to see its packets.
- **Rules** stores filters by name. A rule can also raise an alarm when packets match, or when matching traffic
  reaches a limit. Alarms run during live capture, alert at most once every ten seconds each, and can show a
  macOS notification.
- **Alert on** (Rules tab) covers what no filter can: a new device, an unknown address, and a program that is new to the
  network. Wavelength first learns for 5 minutes of capture, without alerts. Addresses with a custom name never alert.
- **Capture rules** (Rules tab) keep or ignore live packets before they are stored. The first rule that matches decides.
  As soon as there is a Keep rule, packets that match no rule are ignored.
- **Log to disk** (Capture menu, off at first) writes every live capture to `.pcap` files, starts a new file at a set size,
  and deletes the oldest files by total size and age. It never deletes files that it didn't name itself.
- **Find in packets** (Option-Command-F) steps through packets that contain a text or bytes.
- **Right-click** a packet to show, hide or stop capturing its address, port, protocol, program, host, country or network
  owner, or to name an address. Names show in all tables and work in filters: `name printer`.
- **Statistics** has tables of hosts, programs, packet sizes, devices and countries. Double-click a row to see its packets.
  **Export report** saves everything as a web page or CSV.
- **Country and network owner** are looked up offline. Filter with `country US` or `owner google`.
- **Calls** lists SIP calls with the packet loss, jitter and estimated quality of each audio stream. Unencrypted PCMU and
  PCMA calls can be played or saved as WAV. The sample capture contains a call.
- **Alarm actions:** a rule can also play a sound, run a program or start logging to disk. The program runs without a
  shell, and gets the alert in `WAVELENGTH_RULE`, `WAVELENGTH_TEXT`, `WAVELENGTH_SOURCE`, `WAVELENGTH_DESTINATION` and `WAVELENGTH_PROTOCOL`.
- **Log files** (Capture menu) searches any number of capture files with a filter, and joins or splits them.
- **Web contents** (View menu) rebuilds pages, pictures and other files from HTTP/1 and HTTP/2. Pages are shown as source.
- **HTTPS keys** (Capture menu) makes your own Chrome or Firefox traffic readable, if the browser was started so that it saves
  its keys. Follow stream and Web contents then use them. Anyone with the key file and a capture can read that traffic.
- **Capture on another computer** (Capture menu) runs `tcpdump` there over SSH. It needs an SSH key and capture rights there.
- **Scheduled reports** (File menu) saves a report every so often during live capture, and one when it ends.
- **Save** writes `.pcap`, `.pcapng`, CSV or text, for all packets or only those shown. Opening accepts `.pcap` and `.pcapng`.

Blue rows were received and purple rows were sent. The Protocol cell is tinted with that protocol's color in the pie.

Settings, names, rules, known devices and logs are kept in `~/Library/Application Support/Wavelength`.

## How it works

    capture thread    raw frames from Scapy's BPF socket
        | bounded queue (losses are counted and shown)
    decode thread     decode.py summary, gate.py capture rules, then engine.py: buffer, connections, totals
        |             then disklog.py, rules.py and watch.py for each stored packet
        | lock, read by a 250 ms timer
    window            packet table, connections, statistics
        | when you select a packet
    tree.py           full Scapy decode of that one packet

Scapy is thorough but too slow to decode every packet on a busy link, so the table uses a small fast decoder
and Scapy decodes the packet you select.

| File | Contents |
| --- | --- |
| `heddle/capture.py` | Interfaces, permission, threads |
| `heddle/decode.py` | Fast summaries |
| `heddle/tree.py` | Scapy field tree with byte positions |
| `heddle/engine.py` | Packet buffer, connections, process names |
| `heddle/stats.py`, `summary.py`, `report.py` | Totals and bandwidth, the statistics tables, the exported report |
| `heddle/gate.py` | Capture rules |
| `heddle/disklog.py` | Log files |
| `heddle/watch.py` | Alarms for new devices, addresses and programs |
| `heddle/voip.py` | SIP calls, RTP loss and jitter |
| `heddle/protocols.py` | Email, file sharing, VPN and other protocols |
| `heddle/tls.py`, `http2.py` | Decrypting with saved keys, HTTP/2 |
| `heddle/audio.py` | Call audio and quality |
| `heddle/logs.py`, `web.py`, `tools_view.py` | Log tools, web contents, and their windows |
| `heddle/names.py`, `geo.py`, `geo.bin` | Custom names, country and network owner |
| `heddle/store.py` | Settings files |
| `heddle/streams.py` | TCP reassembly |
| `heddle/filters.py` | Filter language |
| `heddle/rules.py`, `rules_view.py` | Saved filters and alarms |
| `heddle/capfile.py` | Reading and writing pcap and pcapng |
| `heddle/app.py`, `views.py`, `panels.py`, `settings_view.py`, `charts.py`, `theme.py` | The window |

Tests: `.venv/bin/python -m unittest discover tests`

## Limits

- **Wi-Fi:** promiscuous mode rarely shows other devices' traffic, because access points and per-device encryption
  hide it. To watch another device, use a mirrored switch port or share this Mac's connection with it.
- **Monitor mode** (raw 802.11 frames) is not supported. Scapy's native macOS socket refuses it.
  Apple's Wireless Diagnostics can record such a file, but Wavelength does not decode 802.11 frames.
- **Encrypted traffic** stays encrypted. You see the server name, sizes and timing.
- **Process names** come from `nettop` every two seconds, so very short connections can be missed.
- **Capture rules by program** start to work once `nettop` has reported a connection, so its first two seconds or so
  are treated as an unknown program.
- **Calls:** SIP inside TLS can't be read, and over TCP each message must fit in one packet. Audio is only recognized if
  the start of the call was captured. Loss and jitter are measured at this Mac, so for sent audio they don't show
  what the other side hears.
- **Call quality** is estimated from codec, loss and jitter. The delay between the callers can't be seen in a capture.
- **HTTPS** can only be read with saved keys, for TLS 1.2 and 1.3 with the usual ciphers, and if the start of the
  connection was captured without gaps. QUIC and HTTP/3 can't be read. Contents compressed with zstd are not unpacked.
- **Remote capture** leaves out port 22 and the SSH port, and doesn't know program names. Graphs use the other
  computer's clock, so they are off if it is wrong.
- **Country** is approximate. Large networks use the same address in many places.
- **Checksums** of sent packets often show as wrong. The network card fills them in after capture.
- **Memory:** the newest 100,000 packets are kept. Connections are limited to the 5,000 most recent.
- **VPN:** on `utun` interfaces you see traffic inside the tunnel, on `en0` the encrypted outside.
- **Large packets:** sent packets can look bigger than the network allows, because the network card splits them later.

## Sharing it

- Scapy is licensed under GPL-2.0-only, and the app contains it. If you give the app to others, license it as a whole under
  GPL version 2 and offer its source. Keep the DB-IP credit below.
- Never share log files, saved captures, reports or key files. They hold private traffic.
- Rebuild from a folder and account whose names you don't mind showing. Some paths end up inside the app.

## Credits

Country and network owner data: [IP Geolocation by DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), December 2026.

## License

Copyright (C) 2026 the Wavelength authors.

This program is free software; you can redistribute it and/or modify it under the terms of version 2 of the GNU General
Public License as published by the Free Software Foundation. It comes with ABSOLUTELY NO WARRANTY. See `LICENSE`.
The country and network owner data in `heddle/geo.bin` has its own license, named under Credits. See `SECURITY.md` for
safe use.
