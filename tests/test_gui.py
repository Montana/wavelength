"""Drives the real window without a display. Set SHOTS=folder to save pictures of each view."""
import errno
import faulthandler
import gc
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools"), os.path.join(ROOT, "tests")]
from PySide6.QtWidgets import QApplication  # noqa: E402

import make_sample as ms  # noqa: E402
from wavelength import app as gui, capfile, capture, engine, history, menubar, rules_view, send, slow, theme, tools_view  # noqa: E402

faulthandler.dump_traceback_later(100, exit=True)  # A window waiting for a click would hang the tests.
qt = QApplication.instance() or QApplication([])
theme.apply(qt)


def spin(until, limit=10):
    end = time.time() + limit
    while not until() and time.time() < end:
        qt.processEvents()
        time.sleep(0.01)
    assert until(), "timed out"


class Window(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.w = gui.MainWindow(os.path.join(d.name, "rules.json"))
        self.w.show()
        self.warnings = []
        self.w.warn = lambda *a: self.warnings.append(a)

    def tearDown(self):
        self.w.unsaved = False
        self.w.close()

    def load(self, path=gui.SAMPLE):
        self.w.open_file(path)
        spin(lambda: not self.w.loading)

    def shot(self, name, widget=None):
        if os.environ.get("SHOTS"):
            qt.processEvents()
            (widget or self.w).grab().save(os.path.join(os.environ["SHOTS"], name + ".png"))

    def set_filter(self, text):
        self.w.filter.setText(text)
        self.w.typing.stop()
        self.w.apply_filter()

    def test_offline_views(self):
        w = self.w
        self.shot("empty")
        self.load()
        total = len(w.engine.packets)
        self.assertEqual(len(w.model.rows), total)
        self.set_filter("http")
        self.assertEqual(len(w.model.rows), 2)
        w.table.selectRow(0)
        t = w.details.tree
        self.assertEqual([t.topLevelItem(i).text(0) for i in range(t.topLevelItemCount())],
                         ["Packet", "Ethernet", "IPv4", "TCP", "HTTP Request"])
        w.details._pick(36)
        self.assertEqual(t.currentItem().text(0), "Destination port")
        self.assertEqual([s.cursor.selectedText() for s in w.details.hex.extraSelections()], ["00 50", ".P"])
        self.shot("packets")
        w.show_state()
        self.assertTrue(w.stream_button.isEnabled())
        s = w.follow_selected()
        self.assertIn("Tray 2 is empty.", s.tabs.widget(0).toPlainText())
        self.assertIn("47 45 54 20 2f 73 74 61", s.tabs.widget(1).toPlainText())
        self.shot("stream", s)
        s.which.setCurrentIndex(1)
        self.assertNotIn("Tray 2", s.views[0].toPlainText())
        s.which.setCurrentIndex(0)
        s.find.setText("toner")
        s._find()
        self.assertEqual(s.views[0].textCursor().selectedText(), "Toner")
        s.close()
        self.set_filter("nonsense")
        self.assertEqual(len(w.model.rows), 2)
        self.shot("bad-filter")
        self.set_filter("")
        self.assertEqual(len(w.model.rows), total)
        w.table.scrollToTop()
        self.shot("all")
        w.tabs.setCurrentIndex(gui.CONNS)
        self.assertEqual(len(w.conns.items), len(w.engine.conns))
        w.conns.topLevelItem(0).setExpanded(True)
        w.refresh_tab()
        self.assertTrue(w.conns.topLevelItem(0).isExpanded())
        self.shot("connections")
        w.tabs.setCurrentIndex(gui.STATS)
        self.shot("statistics")

    def test_save_and_reopen(self):
        self.load()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "x.pcap")
            self.set_filter("dns")
            n = len(self.w.model.rows)
            self.assertTrue(self.w.write(path, self.w.model.rows, True))
            self.set_filter("")
            self.load(path)
            self.assertEqual(len(self.w.model.rows), n)
            bad = os.path.join(d, "bad.pcap")
            with open(bad, "wb") as f:
                f.write(b"not a capture")
            self.load(bad)
            self.assertEqual((len(self.warnings), len(self.w.model.rows)), (1, n))

    def test_live_pipeline(self):
        """The real threads, fed through a pipe in the layout that the kernel uses."""
        with open(gui.SAMPLE, "rb") as f:
            recs = list(capfile.read_packets(f))
        # Datagrams, because each read from the kernel returns whole records.
        rd, wr = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        wr.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)

        class Socket:
            def __init__(self, **kw):
                pass
            fileno = lambda s: rd.fileno()
            get_blen = lambda s: 524288
            get_stats = lambda s: (0, 3)
            close = lambda s: rd.close()

        with mock.patch.object(capture.supersocket, "L2bpfListenSocket", Socket), \
                mock.patch.object(capture.fcntl, "ioctl", lambda *a: struct.pack("I", 1)), \
                mock.patch.object(capture, "has_access", lambda: True), \
                mock.patch.object(capture, "local_addresses", lambda: {ms.ME}):
            self.set_filter("dns")
            w = self.w
            w.log.settings = {**w.log.settings, "on": True, "file_mb": 1, "total_mb": 100}
            w.gate_view.store([{"action": "ignore", "filter": "arp"}])
            for part in w.watch.data.values():
                part["left"] = 0
            w.watch.settings["notify"] = False
            w.schedule.settings["on"] = True
            self.w.rules_view._store([{"name": "Web server", "filter": "ip 203.0.113.90", "alarm": "match", "notify": False},
                                      {"name": "Busy network", "alarm": "traffic", "kbps": 50, "notify": False},
                                      {"name": "DNS", "filter": "dns", "alarm": "none"}])
            self.w.toggle()
            self.assertTrue(self.w.capture.running)
            for _, _, data, n in recs:
                now = time.time()
                rec = struct.pack("<IIIIH", int(now), int(now % 1 * 1e6), len(data), n, 18) + data
                rec += b"\0" * (-len(rec) % 4)
                while True:
                    try:
                        wr.send(rec)
                        break
                    except OSError as e:
                        if e.errno != errno.ENOBUFS:
                            raise
                        qt.processEvents()
            spin(lambda: self.w.last_no == len(recs) - 2)  # Without the two ARP packets.
            self.assertEqual(len(self.w.model.rows), 34)
            self.assertIn("3 packets missed", self.w.state.text())
            self.assertIn("2 ignored", self.w.state.text())
            self.assertIn("Logging to disk", self.w.state.text())
            self.w.tabs.setCurrentIndex(gui.STATS)
            self.shot("live")
            seen = self.w.rules_view.alerts
            self.assertEqual({seen.topLevelItem(i).text(1) for i in range(seen.topLevelItemCount())},
                             {"Web server", "Busy network", "New device"})
            self.w.tabs.setCurrentIndex(gui.RULES)
            self.w.tick()
            self.shot("rules")
            item = next(seen.topLevelItem(i) for i in range(seen.topLevelItemCount()) if seen.topLevelItem(i).text(1) == "Web server")
            seen.itemDoubleClicked.emit(item, 0)
            self.assertIn("203.0.113.90", (self.w.current().src, self.w.current().dst))
            self.shot("tree")
            self.w.toggle()
            self.assertFalse(self.w.capture.running)
            self.assertTrue(self.w.unsaved)
            self.assertTrue(self.w.may_discard())  # Everything is in the log files, so nothing is lost.
            logged = []
            for name in sorted(os.listdir(w.log.settings["folder"])):
                with open(os.path.join(w.log.settings["folder"], name), "rb") as f:
                    logged += [r[2] for r in capfile.read_packets(f)]
            self.assertEqual(logged, [r[2] for r in recs if r[2][12:14] != b"\x08\x06"])
            self.assertTrue(os.path.exists(w.watch.path))
            self.assertEqual(len(os.listdir(w.schedule.settings["folder"])), 1)
            w.go_to(None)
            self.assertEqual(len(self.warnings), 1)
        wr.close()

    def test_search(self):
        w = self.w
        self.load()
        w.open_find()
        self.assertTrue(w.find.isVisible())
        w.table.selectRow(0)
        w.find.field.setText("tray 2")
        w.find_next(1)
        first = w.current()
        self.assertIn(b"Tray 2", first.data)
        self.assertEqual([s.cursor.selectedText() for s in w.details.hex.extraSelections()][-1][-6:], "Tray 2"[-6:])
        self.shot("find")
        w.find_next(1)  # The only match, found again from the top.
        self.assertIs(w.current(), first)
        self.assertIn("wrapped", w.find.note.text())
        w.find.field.setText("old-server.example.com")
        w.find_next(1)
        a = w.current().no
        w.find_next(1)
        self.assertGreater(w.current().no, a)
        w.find_next(-1)
        self.assertEqual(w.current().no, a)
        w.find.field.setText("not in there")
        w.find_next(1)
        self.assertEqual((w.find.note.text(), w.current().no), ("No match", a))
        w.find.kind.setCurrentIndex(1)
        w.find.field.setText("53:53 48 2D")
        w.find_all()
        self.assertEqual((w.filter.text(), len(w.model.rows)), ('hex "53 53 48 2d"', 2))
        w.find.field.setText("5")
        w.find_next(1)
        self.assertIn("pairs", w.find.note.text())
        w.find.field.setText("")
        w.find_next(1)
        self.assertIn("Enter", w.find.note.text())

    def test_quick_filters(self):
        w = self.w
        self.load()
        for p in {p.proto: p for p in w.engine.packets}.values():
            for label, expr in w.quick_filters(p):
                self.assertTrue(gui.compile_filter(expr)(p), (label, expr))
        web = next(p for p in w.engine.packets if p.proto == "HTTP")
        exprs = [x for _, x in w.quick_filters(web)]
        self.assertTrue({"port 80", "http", 'host "printer.example.com"', "src 192.168.1.20"} <= set(exprs), exprs)
        total = len(w.model.rows)
        w.narrow("dns")
        dns = len(w.model.rows)
        w.show_only("")
        w.narrow("not dns")
        self.assertEqual(len(w.model.rows), total - dns)
        w.show_only("dns or http")
        w.narrow("not http")
        self.assertEqual((w.filter.text(), len(w.model.rows)), ("(dns or http) and not http", dns))
        w.filter.setText("dns or")
        w.narrow("http")
        self.assertEqual(w.filter.text(), "http")
        w.details.find_bytes.emit(b"SSH-")
        self.assertEqual(len(w.model.rows), 2)
        class Menu(gui.QMenu):  # Real menus, except that they don't open and wait.
            def exec(self, *_):
                shown.append(self)

        shown = []
        with mock.patch.object(gui, "QMenu", Menu):
            w.show_only("")
            for row in range(0, total, 97):
                w.table.scrollTo(w.model.index(row, 4))
                w.packet_menu(w.table.visualRect(w.model.index(row, 4)).center())
            w.tabs.setCurrentIndex(gui.CONNS)
            w.conn_menu(w.conns.visualItemRect(w.conns.topLevelItem(0)).center())
        self.assertEqual(len(shown), len(range(0, total, 97)) + 1)

    def test_names(self):
        w = self.w
        self.load()
        w.set_name("203.0.113.90", "Hall printer")
        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(w.settings_path), "names.json")))
        w.show_only("name hall")
        self.assertGreater(len(w.model.rows), 0)
        self.assertEqual(w.model.data(w.model.index(0, 6)), "Hall printer")
        self.assertIn("203.0.113.90", w.model.data(w.model.index(0, 6), gui.Qt.ItemDataRole.ToolTipRole))
        w.tabs.setCurrentIndex(gui.CONNS)
        texts = [w.conns.topLevelItem(i).text(0) for i in range(w.conns.topLevelItemCount())]
        self.assertTrue(any("Hall printer" in t for t in texts))
        w.set_name("not an address", "x")
        self.assertEqual(len(self.warnings), 1)
        d = gui.NamesDialog(w, gui.BOOK)
        self.assertEqual(d.table.rowCount(), 1)
        d.add("nonsense", "x")
        d.accept()
        self.assertIn("not an IP", d.error.text())
        d.table.item(1, 0).setText("10.0.0.7")
        self.shot("names", d)
        d.accept()
        self.assertEqual(gui.BOOK.table, {"203.0.113.90": "Hall printer", "10.0.0.7": "x"})
        w.set_name("203.0.113.90", "")
        self.assertEqual(len(w.model.rows), 0)

    def test_statistics_and_calls(self):
        w = self.w
        self.load()
        for ip in ("8.8.8.8", "1.1.1.1", "193.0.6.139"):
            data = ms.udp(ms.ME, 5000, ip, 5001, b"x" * 1200)
            w.engine.ingest(1767200058, 1, data, len(data), False)
        w.tabs.setCurrentIndex(gui.STATS)
        for i, (view, _) in enumerate(w.stat_views, 1):
            w.stat_tabs.setCurrentIndex(i)
            self.assertGreater(view.topLevelItemCount(), 0)
            self.shot("stats-" + w.stat_tabs.tabText(i).lower().replace(" ", "-"))
        hosts = w.stat_views[0][0]
        self.assertEqual(hosts.topLevelItem(0).text(0), ms.ME)
        w.stat_tabs.setCurrentIndex(1)
        hosts.setCurrentItem(hosts.topLevelItem(1))
        w.refresh_tab()
        self.assertTrue(hosts.topLevelItem(1).isSelected())
        want = hosts.topLevelItem(1).text(0)
        hosts.itemDoubleClicked.emit(hosts.topLevelItem(1), 0)
        self.assertEqual((w.filter.text(), w.tabs.currentIndex()), ("ip " + want, gui.PACKETS))
        w.tabs.setCurrentIndex(gui.CALLS)
        call = w.calls.topLevelItem(0)
        self.assertEqual((call.text(2), call.childCount(), call.child(1).text(7)), ("Ended", 2, "10 (2.5%)"))
        self.shot("calls")
        w.calls.itemDoubleClicked.emit(call.child(1), 0)
        self.assertEqual(len(w.model.rows), 390)
        w.table.selectRow(3)
        self.shot("rtp")
        w.show_only("sip")
        w.table.selectRow(0)
        self.shot("sip")
        with tempfile.TemporaryDirectory() as d:
            for name in ("r.html", "r.csv"):
                w.write_report(os.path.join(d, name))
                self.assertGreater(os.path.getsize(os.path.join(d, name)), 2000)
            if os.environ.get("SHOTS"):
                w.write_report(os.path.join(os.environ["SHOTS"], "report.html"))
            w.write_report(os.path.join(d, "none", "r.html"))
        self.assertEqual(len(self.warnings), 1)

    def test_logs_window(self):
        w = self.w
        folder = w.log.settings["folder"]
        os.makedirs(folder)
        with open(gui.SAMPLE, "rb") as f:
            recs = list(capfile.read_packets(f))
        for name, part in (("a.pcap", recs[:1500]), ("b.pcap", recs[1500:])):
            with open(os.path.join(folder, name), "wb") as f:
                out = capfile.Writer(f, 1)
                for r in part:
                    out.write(*r)
        d = w.open_logs()
        idle = lambda: d.job is None and not w.loading
        self.assertEqual(d.list.topLevelItemCount(), 2)
        d.field.setText("bogus")
        d.search()
        self.assertIn("not a filter word", d.note.text())
        d.field.setText("dns")
        d.search()
        self.assertFalse(d.busy_off[0].isEnabled())
        spin(idle)
        self.assertEqual((len(w.model.rows), w.title), (34, "Search: dns"))
        self.shot("logs", d)
        a, b = (os.path.join(folder, n) for n in ("a.pcap", "b.pcap"))
        d.join_to([a, b], os.path.join(folder, "j.pcapng"))
        spin(idle)
        d.split_to(os.path.join(folder, "j.pcapng"), folder, 1)
        spin(idle)
        self.assertIn("Made 4 files", d.note.text())
        self.assertEqual(d.list.topLevelItemCount(), 7)
        d.split_to(os.path.join(folder, "j.pcapng"), folder, 1)
        spin(idle)
        self.assertIn("exists", d.note.text())
        d.open_path.emit(os.path.join(folder, "j.pcapng"))
        spin(idle)
        self.assertEqual(len(w.model.rows), len(recs))
        d.close()

    def test_web_window(self):
        w = self.w
        w.open_web()
        self.assertEqual(self.warnings[-1][0], "No web contents")
        self.load()
        d = w.open_web()
        self.assertIn("Tray 2 is empty", d.text.toPlainText())
        self.shot("web", d)
        with tempfile.TemporaryDirectory() as folder:
            d.save_to(folder, d.items)
            d.save_to(folder, d.items)
            self.assertEqual(sorted(os.listdir(folder)), ["status-2.html", "status.html"])
        d.list.itemDoubleClicked.emit(d.list.topLevelItem(0), 0)
        self.assertEqual({p.conn.rport for p in w.model.rows}, {80})
        d.close()

    def test_calls_can_be_played(self):
        w = self.w
        self.load()
        w.tabs.setCurrentIndex(gui.CALLS)
        self.assertFalse(w.play_button.isEnabled())
        w.calls.setCurrentItem(w.calls.topLevelItem(0).child(1))
        self.assertTrue(w.play_button.isEnabled())
        self.assertRegex(w.calls.topLevelItem(0).child(0).text(11), "4.4 good")
        self.assertRegex(w.calls.topLevelItem(0).child(1).text(11), "^[34]")
        self.shot("calls")
        started = []
        with mock.patch.object(tools_view.QProcess, "start", lambda s, program, args: started.append((program, args))):
            w.play_call()
            path = started[0][1][0]
            self.assertEqual((started[0][0], w.play_button.text()), ("/usr/bin/afplay", "Stop"))
            self.assertGreater(os.path.getsize(path), 200_000)
            w.play_call()
        self.assertEqual((w.player.process, w.play_button.text(), os.path.exists(path)), (None, "Play call", False))
        w.play_call(number=99)
        self.assertEqual(self.warnings[-1][0], "This call can't be played")

    def test_saving_formats(self):
        w = self.w
        self.load()
        w.unsaved = True
        with tempfile.TemporaryDirectory() as d:
            for name, still in (("x.csv", True), ("x.txt", True), ("x.pcapng", False)):
                self.assertTrue(w.write(os.path.join(d, name), w.engine.snapshot()))
                self.assertEqual(w.unsaved, still, name)
            with mock.patch.object(gui.QFileDialog, "getSaveFileName", lambda *a: (offered.append(a[3]) or "", "")):
                offered = []
                w.save(reopen=True)
                w.save()
            self.assertNotIn("csv", offered[0])
            self.assertIn("csv", offered[1])
            self.load(os.path.join(d, "x.pcapng"))
        self.assertEqual(len(w.model.rows), 3190)

    def test_remote_and_keys(self):
        w = self.w
        d = gui.RemoteDialog(w, {})
        d.host.setText("-oProxyCommand=x")
        d.accept()
        self.assertIn("user@name", d.error.text())
        d.host.setText("me@far")
        d.iface.setText("eth0")
        self.shot("remote", d)
        self.shot("keys", gui.KeysDialog(w, "", "/tmp/a folder/k.txt"))
        with tempfile.TemporaryDirectory() as folder:
            fake = os.path.join(folder, "ssh")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\ncat '%s'\necho 'tcpdump: far problem' >&2\n[ \"$2\" = stay ] || exec sleep ${LINGER:-0}\n" % gui.SAMPLE)
            os.chmod(fake, 0o700)
            w.remote = d.settings()
            with mock.patch.object(capture, "SSH", fake):
                w.start_remote()
                self.assertTrue(w.capture.running)
                spin(lambda: len(self.warnings) == 1)
                self.assertIn("far problem", self.warnings[0][1])
                self.assertEqual((len(w.engine.packets), w.capture.running), (3190, False))
                w.unsaved = False
                with mock.patch.dict(os.environ, {"LINGER": "60"}):
                    w.start_remote()
                    far = w.capture._far
                    spin(lambda: w.last_no == 3190)
                    self.assertIn("me@far (eth0)", w.windowTitle())
                    t = time.time()
                    w.toggle()
                    self.assertLess(time.time() - t, 3)
                    self.assertIsNotNone(far.poll())
                w.tick()
                self.assertEqual((len(self.warnings), w.capture.running), (1, False))
        w.keys.path = "/no/such/file"
        w.save_settings()
        self.assertEqual(w.load_keys(), {})
        again = gui.MainWindow(w.rules.path)
        self.assertEqual((again.keys.path, again.remote["host"]), ("/no/such/file", "me@far"))
        again.close()

    def test_quic_with_keys(self):
        import test_quic
        w = self.w
        wire, _, _ = test_quic.load("aes256")
        with tempfile.TemporaryDirectory() as d:
            path, keys = os.path.join(d, "q.pcap"), os.path.join(d, "k")
            with open(path, "wb") as f:
                out = capfile.Writer(f, 1)
                for p in test_quic.capture(wire).packets:
                    out.write(p.ts, p.link, p.data, p.length)
            with open(keys, "w") as f:
                f.write(test_quic.SESSIONS["aes256"]["keys"])
            self.load(path)
            cid = w.engine.packets[0].conn.id
            locked = w.follow(cid)
            self.assertNotIn("/page/0", locked.views[0].toPlainText())
            w.keys.path = keys
            clear = w.follow(cid)
            self.assertIn(":path: /page/0", clear.views[0].toPlainText())
            self.assertIn("line 3", clear.views[0].toPlainText())
            pages = w.open_web()
            self.shot("quic", clear)
            for x in (locked, clear, pages):
                x.close()
        self.assertEqual(self.warnings, [])

    def test_summary(self):
        w = self.w
        s = w.summary
        self.assertEqual((w.tabs.currentIndex(), s.when.currentText(), s.head.text()), (gui.SUMMARY, "Today", "Nothing here yet"))
        self.load()
        self.assertEqual(w.tabs.currentIndex(), gui.PACKETS)
        w.tabs.setCurrentIndex(gui.SUMMARY)
        s.refresh(True)
        self.assertIn("In this capture, your Mac received", s.head.text())
        self.assertIn("example.com", s.text.text())
        plain = next(i for i, f in enumerate(s.found) if "Not encrypted" in f.text)
        s._follow(str(plain))
        self.assertEqual(w.tabs.currentIndex(), gui.PACKETS)
        self.assertTrue(0 < len(w.model.rows) < 3190)
        s._follow("99")
        # Days before, with a name that tries to be HTML.
        from wavelength.history import Use, day_of
        now = time.time()
        for n in range(8, -1, -1):
            w.history._store(day_of(now - n * 86400), [Use("<b>Mail", "a.com", "Ireland", 4_000_000 * (n + 1), 900_000, 3), Use("Mail%d" % n, "b.com", "", 5, 0, 1)], 3600)
        s.when.setCurrentIndex(2)
        s._choose()
        self.assertTrue(s.bars.isVisibleTo(s))
        self.assertIn("&lt;b&gt;Mail", s.text.text())
        self.assertIn("7 programs used the network for the first time", s.text.text())
        s.by.setCurrentIndex(1)
        self.assertEqual({s.table.topLevelItem(i).text(0) for i in range(2)}, {"a.com", "b.com"})
        s._follow("0")
        self.assertEqual((s.by.currentIndex(), s.table.currentItem().text(0)), (0, "<b>Mail"))
        self.shot("summary-test")
        with mock.patch.object(gui.QMessageBox, "question", return_value=gui.Buttons.Yes):
            w.forget_history()
        self.assertEqual(s.head.text(), "Nothing here yet")
        s.keep.setChecked(False)
        again = gui.MainWindow(w.rules.path)
        self.assertFalse(again.history.settings["on"] or again.summary.keep.isChecked())
        again.close()
        self.assertEqual(self.warnings, [])

    def test_menu_bar(self):
        w, menu = self.w, self.w.menubar
        self.assertFalse(menu.on)  # The offscreen screen has no menu bar.
        self.load()
        with mock.patch.object(gui.MenuBar, "on", True), mock.patch.object(w.capture, "stop"), \
                mock.patch.object(w.capture, "running", True), mock.patch.object(w.awake, "set"):
            w.tick()
            self.assertEqual((menu.toggle.text(), "is capturing" in menu.icon.toolTip()), ("Stop capture", True))
            with mock.patch.object(w, "ask_background", return_value=False):
                w.close()
            self.assertTrue(w.isVisible())  # Cancel keeps the window.
            w.told = True
            w.close()
            self.assertEqual((w.isVisible(), w.quitting, w.timer.isActive()), (False, False, True))
            w.app_state(gui.Qt.ApplicationState.ApplicationActive)  # A click on the Dock icon.
            self.assertTrue(w.isVisible())
            w.close()
            type(w).warn(w, "Problem", "It must not stay hidden.")
            self.assertTrue(w.isVisible())
            for box in w.findChildren(gui.QMessageBox):
                box.close()
            w.close()
            # Quit in the Dock asks about unsaved packets, and Cancel keeps everything as it was.
            w.unsaved = True
            with mock.patch.object(gui.QMessageBox, "question", return_value=gui.Buttons.Cancel) as asked:
                e = gui.QEvent(gui.QEvent.Type.Quit)
                self.assertTrue(w.eventFilter(qt, e))
            self.assertEqual((asked.call_count, e.isAccepted(), w.isVisible(), w.quitting), (1, False, True, False))
        w.tick()
        self.assertEqual(menu.toggle.text(), "Start capture")
        w.unsaved = False
        self.assertFalse(w.eventFilter(qt, gui.QEvent(gui.QEvent.Type.Quit)))
        self.assertTrue(w.quitting)
        w.close()
        self.assertFalse(w.isVisible())

    def test_menu_bar_totals_and_setting(self):
        w, menu = self.w, self.w.menubar
        menu.opened()
        self.assertEqual((menu.state.text(), menu.today.text()), ("Not capturing", "Nothing captured today"))
        w.history._store(history.day_of(time.time()), [history.Use("Safari", "a.example", "", 2_000_000, 1000, 1)], 5)
        menu.opened()
        self.assertEqual(menu.today.text(), "Today: 2.0 MB received, 1.0 KB sent")
        w.history.settings["on"] = False
        menu.opened()
        self.assertFalse(menu.today.isVisible())
        w.set_menubar()
        again = gui.MainWindow(w.rules.path)
        self.assertFalse(again.menubar.wanted)
        again.close()

    def test_macos_is_told_about_the_capture(self):
        a = menubar.Awake()
        a.set(True)
        token = a.token
        a.set(True)
        self.assertEqual((bool(token), a.token), (True, token))
        a.set(False)
        self.assertIsNone(a.token)

    def test_why_is_it_slow(self):
        w, C = self.w, slow.Check
        w.summary.ask_slow.emit()
        s = w.slow_window
        self.assertTrue(s.isVisible())
        s.site.setText("not a site")
        s.start()
        self.assertEqual((s.run, s.head.text()), (None, "Type a website, for example example.com."))
        s.site.setText("a.example")
        found = [C("wifi", slow.BAD, "Very weak, -85 dBm"), C("router", slow.SLOW, "Answers in 80 ms <b>", {"time": .08}), C("internet", slow.GOOD, "Fine"),
                 C("dns", slow.SLOW, "Your DNS server answered in 200 ms", {"time": .2}), C("site", slow.GOOD, "Fine")]
        with mock.patch.object(slow, "check", lambda target, e, speed, report, stop: [report(c) for c in found]):
            s.start()
            self.assertFalse(s.go.isEnabled())
            spin(lambda: not s.run)
        self.assertEqual((s.head.text(), s.go.text()), ("Your Wi-Fi signal is very weak.", "Check again"))
        self.assertIn("Also: Looking up website names is slow.", s.more.text())
        self.assertEqual((s.rows["router"][2].text(), s.rows["router"][2].textFormat()), ("Answers in 80 ms <b>", gui.Qt.TextFormat.PlainText))
        self.assertIn("Start a capture first", s.rows["busy"][2].text())
        self.assertFalse(s.rows["speed"][0].isVisible())
        s.copy.click()
        self.assertIn("Router: Slow. Answers in 80 ms <b>", qt.clipboard().text())
        if os.environ.get("SHOTS"):
            s.grab().save(os.path.join(os.environ["SHOTS"], "slow.png"))
        with mock.patch.object(slow, "check", side_effect=OSError("broken")):
            s.start()
            spin(lambda: not s.run)
        self.assertEqual((s.head.text(), s.todo.text()), ("The check did not finish.", "broken"))
        with mock.patch.object(slow, "check", lambda *a: time.sleep(.2)):  # Closing the window in the middle.
            s.start()
            run = s.run
            s.close()
            self.assertEqual((run["stop"], s.run, s.timer.isActive()), (True, None, False))
            spin(lambda: run["done"])

    def test_send_window(self):
        w = self.w
        self.load()
        p = next(p for p in w.engine.packets if p.proto == "HTTP")
        with mock.patch.object(capture, "has_access", lambda: False):
            self.assertIsNone(w.open_send(p))
        self.assertEqual(self.warnings.pop()[0], "Wavelength can't send yet")
        with mock.patch.object(capture, "has_access", lambda: True):
            d = w.open_send(p)
        self.assertIn("HTTP", d.preview.text())
        self.assertEqual(d.data(), p.data)
        d.bytes.setPlainText("zz")
        self.assertEqual((d.go.isEnabled(), "Use only pairs" in d.preview.text()), (False, True))
        with mock.patch.object(send, "template", side_effect=send.SendError("No router was found.")):
            d.fill(1)
        self.assertEqual(d.error.text(), "No router was found.")
        d.fill(0)
        calls = []

        def fake(iface, link, data, count, pause, stop, sent):
            calls.append((link, data, count, pause))
            sent(1)
            while not stop():
                time.sleep(.01)
            raise send.SendError("Packet 2 was not sent.")
        d.count.setValue(5)
        with mock.patch.object(send, "send", fake):
            d.go.click()
            spin(lambda: d.done_text.text() == "1 of 5 sent")
            self.assertEqual(d.go.text(), "Stop")
            d.go.click()
            spin(lambda: not d.job)
        self.assertEqual((calls, d.go.text(), d.error.text()), ([(p.link, p.data, 5, 1000)], "Send", "Packet 2 was not sent."))
        d.error.setText("")
        if os.environ.get("SHOTS"):
            d.grab().save(os.path.join(os.environ["SHOTS"], "send.png"))
        d.close()

    def test_clean_up_stays_on_this_thread(self):
        self.assertFalse(gc.isenabled())
        where = []

        class Loop:
            def __init__(self):
                self.me = self

            def __del__(self):
                where.append(threading.current_thread())
        Loop()
        t = threading.Thread(target=lambda: [[] for _ in range(100_000)])
        t.start()
        t.join()
        self.assertEqual(where, [])
        self.w.sweep()
        self.assertEqual(where, [threading.main_thread()])

    def test_look_and_limit(self):
        w = self.w
        self.addCleanup(theme.apply, qt)
        self.load()
        w.go_to(next(p for p in w.engine.packets if p.proto == "HTTP"))
        stream = w.follow(w.current().conn.id)
        w.set_look("dark")
        qt.processEvents()
        self.assertEqual((theme.WAYS["in"].name(), w.palette().color(w.backgroundRole()).lightness() < 80), (theme.DARK["ways"][0], True))
        first = stream.views[0].document().firstBlock().begin().fragment().charFormat().foreground().color().name()
        self.assertEqual(first, theme.DARK["ways"][1])
        stream.close()
        for i in range(6):
            w.tabs.setCurrentIndex(i)
            self.shot("dark-%d" % i)
        with mock.patch.object(gui.QInputDialog, "getItem", lambda *a: (a[3][3], True)):
            w.ask_limit()
        again = gui.MainWindow(w.rules.path)
        self.assertEqual((again.look, again.engine.limit), ("dark", 500_000))
        again.close()
        w.engine.limit = 100
        with mock.patch.object(engine, "TRIM", 10):
            w.engine.reset("live")
            with open(gui.SAMPLE, "rb") as f:
                for rec in list(capfile.read_packets(f))[:400]:
                    w.engine.ingest(*rec, True)
        self.assertLessEqual(len(w.engine.packets), 110)
        w.set_look("light")
        self.assertEqual(theme.WAYS["in"].name(), theme.LIGHT["ways"][0])

    def test_report_and_rule_dialogs(self):
        w = self.w
        d = gui.ReportDialog(w, w.schedule.settings)
        d.on.setChecked(True)
        d.minutes.setValue(5)
        self.shot("report-dialog", d)
        with mock.patch.object(gui, "ReportDialog", lambda *a: d), mock.patch.object(d, "exec", lambda: d.accept() or 1):
            w.report_settings()
        again = gui.MainWindow(w.rules.path)
        self.assertEqual((again.schedule.settings["on"], again.schedule.settings["minutes"]), (True, 5))
        again.close()
        r = rules_view.RuleDialog(w, {"filter": "arp", "sound": "Ping", "run": "say"})
        self.shot("rule-dialog", r)
        r.accept()
        self.assertIn("full path", r.error.text())
        r.run.setText("/usr/bin/say hi")
        r.log.setChecked(True)
        r.accept()
        self.assertEqual((r.rule["sound"], r.rule["run"], r.rule["log"]), ("Ping", "/usr/bin/say hi", True))

    def test_settings_are_kept(self):
        w, folder = self.w, os.path.dirname(self.w.settings_path)
        d = gui.LogDialog(w, w.log.settings)
        self.assertEqual(d.folder.text(), os.path.join(folder, "Logs"))
        d.on.setChecked(True)
        d.total_mb.setValue(60)
        d.accept()
        self.assertIn("twice", d.error.text())
        d.total_mb.setValue(500)
        self.shot("log-dialog", d)
        with mock.patch.object(gui, "LogDialog", lambda *a: d), mock.patch.object(d, "exec", lambda: d.accept() or 1):
            w.log_settings()
        w.rules_view.watch_bar.boxes["program"].setChecked(False)
        w.gate_view.store([{"action": "ignore", "filter": "dns"}, {"action": "keep", "filter": "tcp"}], 1)
        w.gate_view.move_rule(-1)
        self.assertIn("Only packets", w.gate_view.caption.text())
        w.tabs.setCurrentIndex(gui.RULES)
        w.rule_tabs.setCurrentIndex(1)
        self.shot("capture-rules")
        again = gui.MainWindow(w.rules.path)
        self.assertEqual((again.log.settings["on"], again.log.settings["total_mb"]), (True, 500))
        self.assertEqual((again.watch.settings["program"], again.watch.settings["device"]), (False, True))
        self.assertEqual([r["action"] for r in again.gate.items], ["keep", "ignore"])
        again.close()
        with open(w.settings_path, "w") as f:
            f.write('{"log": {"file_mb": "x"}, "watch": 3}')
        gui.MainWindow(w.rules.path).close()

    def test_old_packets_leave_the_table(self):
        with mock.patch.object(engine, "MAX_PACKETS", 500), mock.patch.object(engine, "TRIM", 100):
            self.load()
            self.w.engine.ingest(1.0, 1, b"\0" * 20, 20, False)
            self.w.tick()
        self.assertEqual(self.w.model.rows, self.w.engine.packets)
        self.assertLessEqual(len(self.w.model.rows), 600)


if __name__ == "__main__":
    unittest.main()
