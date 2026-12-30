<p align="center">
  <img src="docs/logo.png" width="180" alt="Wavelength logo">
</p>

<h1 align="center">Wavelength</h1>

<p align="center">
  <a href="https://github.com/Montana/wavelength/actions/workflows/tests.yml"><img src="https://github.com/Montana/wavelength/actions/workflows/tests.yml/badge.svg" alt="Test results"></a>
</p>

Wavelength is a packet analyzer for macOS. It shows what your Mac is saying to the network, which programs are doing the
talking, and who is on the other end. It is written in Python, with Scapy for capturing and decoding and PySide6 for the
window.

This is version 0.1, an early version. Expect some rough edges.

![The packet list, with one web request selected and taken apart below it](docs/packets.png)

Every packet gets a line in the list. Select one to see it taken apart underneath, with its fields on the left and its raw
bytes on the right. The traffic in all of these pictures is invented.

## Getting started

You need a Mac with Python 3.10 or later. Download the source, then double-click `wavelength.command` or run it from
Terminal. The first run sets everything up, which takes a minute or so, and then the window opens.

    ./wavelength.command

If you just want to look around, choose File > Open sample capture. Its traffic is invented, and it includes a web page
and a phone call for you to explore.

To get a normal app that opens with a double-click, build one:

    python3 -m venv .venv
    .venv/bin/pip install -r requirements-build.txt
    .venv/bin/python tools/make_app.py

The app works on the Mac that built it. Other Macs will block it, because it isn't signed with an Apple developer account.

## What is my Mac doing?

The Summary tab answers that in plain words: which program used the most data, which websites it went to, what is new, and
what wasn't encrypted. Click a sentence to see what is behind it.

![The Summary tab with a week of history](docs/summary.png)

It can look at the current capture, or at today, the last week or the last month. For that, Wavelength keeps a small total
for each day of how much data each program exchanged with each website. Packets and their contents are not part of it, it
stays on your Mac for 90 days, and it only covers the time that Wavelength was capturing. You can turn this off or delete it
on the same tab.

When something feels slow, click Why is it slow? and type the website. Wavelength checks your Wi-Fi signal, router, internet
connection, DNS servers and the website itself, tells you which one causes the delay, and says what you can do about it.
During a capture it also tells you when one of your own programs is using up the connection.

![Why is it slow?, with a weak Wi-Fi signal as the answer](docs/slow.png)

## Capturing

Pick a network at the top left and click Start capture. The first time, Wavelength asks for permission to use the capture
devices, and macOS asks for your password. That permission lasts until you restart, and until then any program running
under your account can capture packets too. Wavelength itself never runs as root. To take the permission back sooner, run
`sudo chown root /dev/bpf*`.

You can close the window while a capture runs. Wavelength then stays in the menu bar and keeps counting, and its menu shows
today's total, stops the capture or opens the window again. If you would rather have closing the window quit, turn off
View > Menu bar icon.

Please only capture on networks that you own or have permission to monitor. On Wi-Fi you will mostly see your own Mac's
traffic, because access points keep other devices' traffic apart. To watch another Mac or a Linux machine, use Capture >
Capture on another computer, which runs `tcpdump` there over SSH.

## Finding things

The filter box takes plain words, and most tcpdump filters work as well:

    443
    dns and text "example"
    process Safari and not port 443
    country US or owner google
    tcp dst port 443 && !(net 10.0.0.0/8)

You can also right-click any packet to show, hide or stop capturing traffic like it, or to give an address a name of your
own. Follow stream puts a whole conversation back together. The Connections and Statistics tabs show who is using the
network and how much, and you can export all of that as a report.

![Traffic over time and by protocol](docs/statistics.png)

The Statistics tab draws traffic over time, with received data above the line and sent data below it, and splits it up by
protocol. The Connections tab groups the same traffic by who your Mac was talking to, with the busiest address first. Open
a row to see each connection on its own.

![Connections, grouped by address](docs/connections.png)

The Rules tab is for things you want to happen by themselves. A rule can alert you when certain traffic appears, play a
sound, run a program or start saving to disk. Wavelength can also tell you when a new device, an unknown address or a new
program shows up, after it has spent five minutes of capture learning what is normal. Capture rules, on the same tab,
decide what gets stored in the first place.

If you turn on Log to disk, every capture is saved as ordinary pcap files, and the oldest are deleted when they take up too
much space. Capture > Log files searches through all of them at once.

## Protocols

Wavelength recognizes about 90 protocols: the web, mail and calls, but also file sharing, printing, screen sharing, databases,
message queues, smart home devices and what routers say to each other. For databases, chat and sign-ins, the packet list only
shows the kind of command, not what it contains. The contents are still in the packet itself.

## Sending packets

To test how a device responds, right-click a packet and choose Send again, or start from an example with Capture > Send a
packet. You can change any byte, and Wavelength corrects the lengths and checksums. It sends at most 100 packets a second and
1,000 at a time. Only send to computers and networks that you own or have permission to test.

## Calls, web pages and HTTPS

The Calls tab lists SIP phone calls with their packet loss, jitter and an estimate of how they sounded. Unencrypted calls
that use the PCMU or PCMA codec can be played back. View > Web contents rebuilds the pages and pictures that were sent over
plain HTTP.

![A phone call with its loss, jitter and quality](docs/calls.png)

HTTPS stays private, with one exception: Chrome and Firefox can save the keys of their own connections to a file, and
Wavelength can use that file to show you your own traffic. This includes HTTP/3, which runs over QUIC and which many large
sites use. Capture > HTTPS keys explains how.

![A QUIC connection in Follow stream, decrypted with saved keys](docs/quic.png)

This is a QUIC connection opened with its saved keys. The request is in purple and the answer in blue, headers first and
then the page itself. Without the keys you would still see the name of the website, but nothing that was sent.

Treat the key file like a password, because anyone who has it along with a capture can read everything in it.

## What it can't do

It can't read encrypted traffic without those keys. A QUIC connection that moves to another network halfway, for example
from Wi-Fi to a phone, can't be followed across the move. It doesn't do Wi-Fi monitor mode, and it
doesn't build or send packets. Program names come from macOS, and a connection that lasts only an instant can end up without one. Countries and network owners are looked up offline and are approximate. Only the newest 100,000 packets stay in
memory. Capture > Packets in memory raises that to 500,000, and logging to disk keeps them all. Bursts of more than about 50,000 packets a second can lose a few.

## For developers

The code is in the `wavelength` folder. Packets travel from `capture.py` through a fast decoder in `decode.py` to
`engine.py`, which keeps the packets and connections, and `app.py` draws the window. Scapy is too slow to fully decode every
packet on a busy network, so it only does that for the one you select. The country data in `geo.bin` can be refreshed with
`tools/make_geo.py`, and the pictures here can be made again with `tools/make_screenshots.py`. The decoder is
checked against Wireshark with `tools/compare.py`, which needs `tshark`. QUIC is tested against
sessions made by another library, aioquic, with `tools/make_quic_sample.py`.

Run the tests with `.venv/bin/python -m unittest discover tests`. They use an invisible window, so nothing pops up.

Settings, rules and logs are stored in `~/Library/Application Support/Wavelength`. None of it leaves your Mac.

## Safety and license

Captures, logs, reports and key files can contain passwords and private messages, so never post them publicly, not even in a
bug report. There is more in [SECURITY.md](SECURITY.md).

Wavelength is free software under the GNU General Public License, version 2 only. It comes with no warranty. The full text
is in [LICENSE](LICENSE). Country and network owner data is
[IP Geolocation by DB-IP](https://db-ip.com), December 2026, licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Copyright (C) 2026 Michael Mendy.
