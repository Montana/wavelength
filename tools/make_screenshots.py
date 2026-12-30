"""Makes the pictures in docs/ from the invented sample capture.

Nothing personal can appear: the window is drawn straight to a file, with a blank temporary profile and a made-up network.
"""
import os
import sys
import tempfile
import time

os.environ["TZ"] = "UTC"  # Local times would hint at where the pictures were made.
time.tzset()

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]
OUT = os.environ.get("SHOTS_TO") or os.path.join(ROOT, "docs")
LOOK = "dark" if "--dark" in sys.argv else "light"


def main():
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication

    from wavelength import app as gui
    from wavelength import capture, theme
    capture.interfaces = lambda: [("en0", "Wi-Fi, 192.168.1.20")]
    qt = QApplication(["Wavelength"])
    theme.apply(qt)
    os.makedirs(OUT, exist_ok=True)

    def spin(seconds=0.4, until=lambda: False):
        end = time.time() + seconds
        while time.time() < end and not until():
            qt.processEvents()
            time.sleep(0.01)

    def shot(widget, name):
        spin()
        widget.grab().save(os.path.join(OUT, name + ".png"))
        print(name, flush=True)

    with tempfile.TemporaryDirectory() as folder:
        w = gui.MainWindow(os.path.join(folder, "rules.json"))
        w.set_look(LOOK)
        w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        w.resize(1280, 800)
        w.show()
        w.open_file(gui.SAMPLE)
        spin(20, lambda: not w.loading)
        spin()
        row = next(i for i, p in enumerate(w.model.rows) if p.proto == "HTTP")
        w.go_to(w.model.rows[row])
        shot(w, "packets")
        for tab, name in ((gui.CONNS, "connections"), (gui.STATS, "statistics"), (gui.CALLS, "calls")):
            w.tabs.setCurrentIndex(tab)
            if tab == gui.CALLS:
                w.calls.setCurrentItem(w.calls.topLevelItem(0))
            shot(w, name)
        # Invented programs and days for the Summary tab.
        import random

        from wavelength.history import Use, day_of
        r, now = random.Random(5), time.time()
        for n in range(29, -1, -1):
            busy = r.uniform(.4, 1.6)
            uses = [Use(p, s, c, int(got * busy * r.uniform(.6, 1.4) * 1e6), int(sent * busy * r.uniform(.6, 1.4) * 1e6), r.randrange(3, 90))
                    for p, s, c, got, sent in (
                        ("Safari and web views", "video.example.net", "Ireland", 420, 9), ("Safari and web views", "example.com", "United States", 90, 6),
                        ("Safari and web views", "news.example.org", "Germany", 38, 2), ("Mail", "mail.example.org", "Germany", 24, 8),
                        ("Backup", "files.example.net", "Netherlands", 6, 160), ("Music", "music.example.com", "Sweden", 85, 1),
                        ("mDNSResponder", "Your own network", "", 1, 1))]
            if n == 2:
                uses.append(Use("Weather", "weather.example.com", "Norway", 3_000_000, 200_000, 4))
            w.history._store(day_of(now - n * 86400), uses, 3600 * r.uniform(3, 9))
        w.summary.when.setCurrentIndex(2)
        w.summary._choose()
        w.tabs.setCurrentIndex(gui.SUMMARY)
        shot(w, "summary")
        # An invented answer to "Why is it slow?".
        from wavelength import slow
        w.open_slow()
        s = w.slow_window
        s.host, s.checks = "example.com", [
            slow.wifi_check(-81, -92, 26, "2.4 GHz"), slow.Check("router", slow.BAD, "Answers in 118 ms, at worst 640 ms. 10% of the pings got lost"),
            slow.internet_check([.17], b"HTTP/1.1 200 OK\r\n\r\nSuccess"), slow.dns_check(["192.0.2.1"], [.13]),
            slow.Check("site", slow.GOOD, "Connects in 190 ms, then takes 85 ms to answer"), slow.busy({}, {1: ("Mail", 90_000, 30_000)}, 3)]
        s.site.setText("example.com")
        s.fill()
        s.adjustSize()
        shot(s, "slow")
        s.close()
        # An invented QUIC session, opened with its own saved keys.
        import test_quic
        from wavelength import capfile
        path, w.keys.path = os.path.join(folder, "quic.pcap"), os.path.join(folder, "k")
        with open(path, "wb") as f:
            out = capfile.Writer(f, 1)
            for p in test_quic.capture(test_quic.load("aes256")[0]).packets:
                out.write(p.ts, p.link, p.data, p.length)
        with open(w.keys.path, "w") as f:
            f.write(test_quic.SESSIONS["aes256"]["keys"])
        w.open_file(path)
        spin(20, lambda: not w.loading)
        show, gui.StreamWindow.show = gui.StreamWindow.show, lambda d: None
        d = w.follow(w.engine.packets[0].conn.id)
        gui.StreamWindow.show = show
        d.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        d.resize(1000, 620)
        d.show()
        shot(d, "quic")
        d.close()
        w.unsaved = False
        w.close()
        w.shutdown()
    os._exit(0)  # Everything is saved, and leaving Qt to Python's exit can crash.


if __name__ == "__main__":
    main()
