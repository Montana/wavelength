"""Main window. Run with: python -m wavelength [file.pcap]"""
import gc
import os
import re
import signal
import sqlite3
import sys
import threading
import time

import shiboken6
from PySide6.QtCore import QEvent, QProcess, Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QActionGroup, QDesktopServices, QGuiApplication, QIcon, QKeySequence
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QInputDialog,
                               QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox, QPushButton,
                               QSplitter, QTabWidget, QToolBar, QVBoxLayout, QWidget)

from . import audio, capfile, capture, report, store, summary, theme, tls, tree, web
from .charts import Bandwidth, ProtocolPie, human, rate
from .decode import PROTOCOLS
from .disklog import DiskLog, LogError
from .engine import MAX_PACKETS, Engine
from .filters import FilterError, compile_filter, quote
from .gate import Gate
from .geo import CREDIT, CREDIT_URL, GEO
from .history import History
from .menubar import Awake, MenuBar
from .names import BOOK
from .panels import Calls, FindBar, StatTable
from .rules import Rules
from .rules_view import GateView, RulesView
from .send_view import SendWindow
from .settings_view import KeysDialog, LogDialog, NamesDialog, RemoteDialog, ReportDialog
from .slow_view import SlowWindow
from .summary_view import SummaryView
from .tools_view import LogsWindow, Player, WebWindow
from .views import Connections, Details, PacketModel, PacketTable, StreamWindow
from .watch import Watch

LOGO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "sample.pcap")
KEEP = (50_000, 100_000, 250_000, 500_000)  # Choices for how many packets stay in memory.
PER_PACKET = 2200  # Bytes of memory, measured with mostly full-size packets.
SUMMARY, PACKETS, CONNS, STATS, RULES, CALLS = range(6)  # The tabs.
FILTER_HELP = """<p style='white-space:pre'><b>Filter examples</b>
443                                    a port
192.168.1.20                      an address
10.0.0.0/8 and udp             a range and a protocol
tcp and not port 443-444
src 10.0.0.5 or dst 10.0.0.9
dns and text "example"       search the contents
hex "16 03 01"                    search for bytes
out and size > 1000            direction and length
process Safari                    program name
host example.com               host name seen in DNS or TLS
name printer                       your own name for an address
country US, owner google      where an address is registered
tcp dst port 443 && !(net 10.0.0.0/8)   tcpdump style
flag syn, mac 02:00:…, sport, dport, conn 12, call 1</p>"""
STAT_TABLES = (("Hosts", summary.hosts, (150, 130, 180, 110, 190, 85, 85, 75), True),
               ("Programs", summary.programs, (260, 100, 100, 90, 100), False),
               ("Packet sizes", summary.sizes, (220, 100, 100), False),
               ("Devices", summary.devices, (140, 130, 140, 220, 85, 85, 75, 140, 140), True),
               ("Countries", summary.countries, (220, 100, 100, 90, 80), False))
SAVE_AS = {"pcap capture (*.pcap)": ".pcap", "pcapng capture (*.pcapng)": ".pcapng",
           "Table as CSV (*.csv)": ".csv", "Text with bytes (*.txt)": ".txt"}
Buttons = QMessageBox.StandardButton


class MainWindow(QMainWindow):
    def __init__(self, rules_path=None):
        super().__init__()
        self.engine = Engine()
        self.rules = Rules(rules_path)
        folder = os.path.dirname(self.rules.path)
        self.settings_path = os.path.join(folder, "settings.json")
        settings, trouble = store.load(self.settings_path, dict, {})
        BOOK.open(os.path.join(folder, "names.json"))
        self.gate = self.engine.gate = Gate(os.path.join(folder, "capture-rules.json"))
        try:
            self.log = DiskLog({"folder": os.path.join(folder, "Logs"), **settings.get("log", {})})
        except (LogError, TypeError) as e:
            self.log, trouble = DiskLog({"folder": os.path.join(folder, "Logs")}), str(e)
        self.engine.limit = settings.get("packets") if settings.get("packets") in KEEP else 0
        self.look = settings.get("look") if settings.get("look") in dict(theme.MODES).values() else "auto"
        theme.apply(QApplication.instance(), self.look)
        own = {"folder": os.path.join(folder, "Reports")}
        try:
            self.schedule = report.Schedule({**own, **settings.get("report", {})})
        except (ValueError, TypeError) as e:
            self.schedule, trouble = report.Schedule(own), str(e)
        path, last = settings.get("keys", ""), settings.get("remote", {})
        self.keys, self.remote = tls.KeyLog(path if isinstance(path, str) else ""), last if isinstance(last, dict) else {}
        self.player, self.logs_window = Player(self), None
        watch = settings.get("watch")
        self.watch = Watch(self.rules.post, os.path.join(folder, "known.json"), watch if isinstance(watch, dict) else {})
        past = settings.get("history")
        self.history = History(os.path.join(folder, "history.db"), past if isinstance(past, dict) else {})
        self.engine.on_retire = self.history.retired
        self.engine.on_live_packet = self.live_packet
        self.engine.on_program = self.watch.program
        problems = [text for text in (
            self.rules.problem, trouble and "Your settings could not be read. " + trouble,
            BOOK.problem and "Your address names could not be read. " + BOOK.problem,
            self.gate.problem and "Your capture rules could not be read, so everything is stored. " + self.gate.problem,
            self.watch.problem and "The list of known devices could not be read. " + self.watch.problem) if text]
        self.unseen, self.slow_window = 0, None
        self.capture = capture.Capture(self.engine)
        self.model, self.filter_fn = PacketModel(), None
        self.last_no, self.epoch, self.unsaved = 0, None, False
        self.loading, self.load_result, self.title = None, None, ""
        self.asking = None
        self.resize(1240, 800)
        self.started = False
        self.quitting, self.told, self.awake = False, settings.get("told") is True, Awake()
        self._build()
        self.menubar = MenuBar(self, settings.get("menubar") is not False)
        self._menus()
        app = QApplication.instance()
        app.installEventFilter(self)
        app.applicationStateChanged.connect(self.app_state)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(250)
        self.slow = QTimer(self)
        self.slow.timeout.connect(lambda: self.isVisible() and self.refresh_tab())
        self.slow.start(1000)
        self.saver = QTimer(self)
        self.saver.timeout.connect(self.save_known)
        self.saver.start(30_000)
        self.adder = QTimer(self)
        self.adder.timeout.connect(self.add_history)
        self.adder.start(5000)
        # Python's clean-up can start on any thread, and Qt crashes when a closed window is destroyed outside the main one.
        gc.disable()
        self.next_sweep = 0.0
        self.sweeper = QTimer(self)
        self.sweeper.timeout.connect(self.sweep)
        self.sweeper.start(5000)
        if problems:
            QTimer.singleShot(0, lambda: self.warn("Some of your settings were not loaded", "\n\n".join(problems)))
        self.tick()
        self.refresh_tab()

    # ---- layout ----
    def _build(self):
        bar = QToolBar("Capture")
        bar.setMovable(False)
        self.addToolBar(bar)
        self.iface = QComboBox()
        self.iface.setMinimumWidth(230)
        self.iface.setAccessibleName("Network interface")
        self.load_interfaces()
        self.start_button = QPushButton("Start capture", objectName="start")
        self.start_button.clicked.connect(self.toggle)
        self.promisc = QCheckBox("Promiscuous")
        self.promisc.setChecked(True)
        self.promisc.setToolTip("Also ask for packets addressed to other devices. Most Wi-Fi networks still hide them.")
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter by address, port or protocol, for example: tcp port 443")
        self.filter.setAccessibleName("Filter")
        self.filter.setClearButtonEnabled(True)
        self.filter.setToolTip(FILTER_HELP)
        self.filter.textChanged.connect(lambda: self.typing.start(200))
        self.typing = QTimer(self, singleShot=True)
        self.typing.timeout.connect(self.apply_filter)
        self.stream_button = QPushButton("Follow stream")
        self.stream_button.setToolTip("Rebuild the whole session of the selected packet as text and hex")
        self.stream_button.clicked.connect(self.follow_selected)
        for w in (self.iface, self.start_button, self.promisc, self.filter, self.stream_button):
            bar.addWidget(w)

        self.table = PacketTable(self.engine.lock)
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setAccessibleName("Packets")
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.verticalHeader().setDefaultSectionSize(21)
        head = self.table.horizontalHeader()
        for i, w in enumerate((64, 112, 46, 78, 170, 66, 170, 66, 66, 120)):
            head.resizeSection(i, w)
        head.setStretchLastSection(True)
        head.setHighlightSections(False)
        self.table.selectionModel().currentRowChanged.connect(self.select)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.packet_menu)
        self.details = Details()
        self.details.find_bytes.connect(lambda data: self.show_only('hex "%s"' % data.hex(" ")))
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.details)
        split.setSizes([430, 290])
        split.setChildrenCollapsible(False)
        self.find = FindBar()
        self.find.hide()
        self.find.step.connect(self.find_next)
        self.find.show_all.connect(self.find_all)
        self.find.closed.connect(self.find.hide)
        packets = QWidget()
        box = QVBoxLayout(packets)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(0)
        box.addWidget(self.find)
        box.addWidget(split, 1)

        self.conns = Connections()
        self.conns.customContextMenuRequested.connect(self.conn_menu)
        self.conns.itemDoubleClicked.connect(lambda it: it.data(0, Qt.ItemDataRole.UserRole + 2) and self.show_only(
            it.data(0, Qt.ItemDataRole.UserRole + 1)))

        overview = QWidget()
        box = QVBoxLayout(overview)
        self.numbers = QLabel()
        self.numbers.setTextFormat(Qt.TextFormat.RichText)
        self.graph, self.pie = Bandwidth(), ProtocolPie()
        box.addWidget(self.numbers)
        box.addWidget(self.graph, 1)
        box.addWidget(self.pie, 1)

        self.stat_tabs = QTabWidget()
        self.stat_tabs.addTab(overview, "Overview")
        self.stat_views = []
        for name, make, widths, nameable in STAT_TABLES:
            t = StatTable(name, widths, nameable)
            t.use_filter.connect(self.show_only)
            t.name_address.connect(self.name_address)
            self.stat_views.append((t, make))
            self.stat_tabs.addTab(t, name)
        self.stat_tabs.currentChanged.connect(self.refresh_tab)
        export = QPushButton("Export report…")
        export.clicked.connect(self.export_report)
        stats = QWidget()
        box = QVBoxLayout(stats)
        box.addWidget(self.stat_tabs, 1)
        self.credit = QLabel("Country and network owner: <a href='%s'>%s</a>. Approximate, and looked up offline."
                             % (CREDIT_URL, CREDIT), openExternalLinks=True)
        foot = QHBoxLayout()
        foot.addWidget(self.credit, 1)
        foot.addWidget(export)
        box.addLayout(foot)

        self.rules_view = RulesView(self.rules, self.watch)
        self.rules_view.watch_bar.changed.connect(self.save_settings)
        self.rules_view.watch_bar.forget.connect(self.forget_known)
        self.gate_view = GateView(self.gate)
        self.gate_view.failed.connect(lambda text: self.warn("The capture rule was not saved", text))
        self.rule_tabs = QTabWidget()
        self.rule_tabs.addTab(self.rules_view, "Filters and alarms")
        self.rule_tabs.addTab(self.gate_view, "Capture rules")
        self.calls = Calls()
        self.calls.use_filter.connect(self.show_only)
        self.calls.menu_for.connect(self.call_menu)
        self.calls.currentItemChanged.connect(lambda *_: self.call_buttons())
        calls = QWidget()
        box, row = QVBoxLayout(calls), QHBoxLayout()
        self.play_button, self.wav_button = QPushButton("Play call"), QPushButton("Save audio…")
        self.play_button.clicked.connect(self.play_call)
        self.wav_button.clicked.connect(self.save_call)
        for b in (self.play_button, self.wav_button):
            row.addWidget(b)
        row.addWidget(QLabel("Received audio is on the left, sent audio on the right. Only unencrypted PCMU and PCMA can be played."))
        row.addStretch()
        box.addLayout(row)
        box.addWidget(self.calls)
        self.player.changed.connect(lambda on: (self.play_button.setText("Stop" if on else "Play call"), self.call_buttons()))
        self.call_buttons()
        self.rules_view.use_filter.connect(self.show_only)
        self.rules_view.show_packet.connect(self.go_to)
        self.rules_view.start_log.connect(self.alarm_log)
        self.rules_view.failed.connect(lambda text: self.warn("The rule was not saved", text))

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.summary = SummaryView(self.engine, self.history)
        self.summary.use_filter.connect(self.show_only)
        self.summary.changed.connect(self.save_settings)
        self.summary.forget.connect(self.forget_history)
        self.summary.ask_slow.connect(self.open_slow)
        for w, name in ((self.summary, "Summary"), (packets, "Packets"), (self.conns, "Connections"), (stats, "Statistics"), (self.rule_tabs, "Rules"),
                        (calls, "Calls")):
            self.tabs.addTab(w, name)
        self.tabs.currentChanged.connect(self.refresh_tab)
        self.setCentralWidget(self.tabs)
        self.state, self.counts = QLabel(), QLabel()
        self.statusBar().addWidget(self.state, 1)
        self.statusBar().addPermanentWidget(self.counts)

    def _menus(self):
        def add(menu, text, fn, key=None):
            a = QAction(text, self)
            if key:
                a.setShortcut(QKeySequence(key))
            a.triggered.connect(lambda: fn())
            menu.addAction(a)
            return a

        m = self.menuBar().addMenu("File")
        add(m, "Open…", self.open_dialog, "Ctrl+O")
        add(m, "Open sample capture", lambda: self.open_file(SAMPLE))
        m.addSeparator()
        add(m, "Save all packets…", self.save, "Ctrl+S")
        add(m, "Save shown packets…", lambda: self.save(True), "Ctrl+Shift+S")
        add(m, "Export report…", self.export_report, "Ctrl+Shift+E")
        add(m, "Scheduled reports…", self.report_settings)
        m.addSeparator()
        add(m, "Quit", self.quit, "Ctrl+Q").setMenuRole(QAction.MenuRole.QuitRole)
        m = self.menuBar().addMenu("Capture")
        add(m, "Start or stop", self.toggle, "Ctrl+E")
        add(m, "Follow stream", self.follow_selected, "Ctrl+Shift+F")
        add(m, "Clear packets", self.clear, "Ctrl+K")
        add(m, "Refresh interfaces", self.load_interfaces)
        m.addSeparator()
        add(m, "Log to disk…", self.log_settings)
        add(m, "Log files…", self.open_logs, "Ctrl+L")
        add(m, "Show log files in Finder", self.show_logs)
        add(m, "Packets in memory…", self.ask_limit)
        add(m, "Capture on another computer…", self.ask_remote)
        add(m, "Send a packet…", self.open_send)
        add(m, "HTTPS keys…", self.key_settings)
        add(m, "Capture rules…", lambda: (self.tabs.setCurrentIndex(RULES), self.rule_tabs.setCurrentIndex(1)))
        m = self.menuBar().addMenu("View")
        add(m, "Filter", lambda: (self.tabs.setCurrentIndex(PACKETS), self.filter.setFocus(), self.filter.selectAll()), "Ctrl+F")
        add(m, "Find in packets…", self.open_find, "Ctrl+Alt+F")
        add(m, "Find next", lambda: self.find_next(1), "Ctrl+G")
        add(m, "Find previous", lambda: self.find_next(-1), "Ctrl+Shift+G")
        add(m, "Why is it slow?", self.open_slow)
        add(m, "Web contents…", self.open_web)
        add(m, "Address names…", self.edit_names)
        m.addSeparator()
        add(m, "Save filter as rule…", lambda: self.rules_view.add(self.filter.text()), "Ctrl+D")
        looks, group = m.addMenu("Appearance"), QActionGroup(self)
        for text, mode in theme.MODES:
            a = add(looks, text, lambda mode=mode: self.set_look(mode))
            a.setCheckable(True)
            a.setChecked(mode == self.look)
            group.addAction(a)
        a = add(m, "Menu bar icon", self.set_menubar)
        a.setCheckable(True)
        a.setChecked(self.menubar.wanted)
        for i, name in enumerate(("Summary", "Packets", "Connections", "Statistics", "Rules", "Calls")):
            add(m, name, lambda i=i: self.tabs.setCurrentIndex(i), "Ctrl+%d" % (i + 1))

    def load_interfaces(self):
        keep = self.iface.currentData()
        self.iface.clear()
        for name, note in capture.interfaces():
            self.iface.addItem("%s (%s)" % (name, note) if note else name, name)
        self.iface.setCurrentIndex(max(0, self.iface.findData(keep)))

    # ---- capture ----
    def toggle(self):
        if self.capture.running:
            self.capture.stop()
            self.end_live()
            return self.tick()
        if self.loading or self.asking or not self.may_discard():
            return
        if not capture.has_access():
            return self.ask_access()
        try:
            self.rules.rearm()
            self.watch.rearm()
            self.log.begin(self.iface.currentData() or "")
            self.capture.start(self.iface.currentData() or "", self.promisc.isChecked())
        except capture.CaptureError as e:
            self.log.end()
            return self.warn("Capture did not start", str(e))
        self.history.begin(time.time())
        self.schedule.begin(time.time())
        self.unsaved, self.title = True, "Live capture on " + self.capture.iface
        self.tick()

    def ask_remote(self):
        if self.capture.running:
            return self.warn("A capture is running", "Stop it before you start another one.")
        if self.loading or self.asking or not self.may_discard():
            return
        d = RemoteDialog(self, self.remote)
        if d.exec():
            self.remote = d.settings()
            self.save_settings()
            self.start_remote()

    def start_remote(self):
        label = "%s (%s)" % (self.remote["host"], self.remote["iface"])
        try:
            command = capture.remote_command(**self.remote)
            self.rules.rearm()
            self.watch.rearm()
            self.log.begin("remote")
            self.capture.start_remote(command, label)
        except capture.CaptureError as e:
            self.log.end()
            return self.warn("Capture did not start", str(e))
        self.schedule.begin(time.time())
        self.unsaved, self.title = True, "Live capture on " + label
        self.tick()

    def ask_limit(self):
        now = KEEP.index(self.engine.limit or MAX_PACKETS)
        names = ["%s packets, up to about %s" % (format(n, ","), summary.human(n * PER_PACKET)) for n in KEEP]
        name, ok = QInputDialog.getItem(self, "Packets in memory", "When there are more, the oldest leave the window. Logging to disk keeps them all.\n"
                                        "Large numbers make filters slower.", names, now, False)
        if ok:
            self.engine.limit = KEEP[names.index(name)]
            self.save_settings()

    def set_look(self, mode):
        self.look = mode
        theme.apply(QApplication.instance(), mode)
        self.save_settings()

    def changeEvent(self, e):
        super().changeEvent(e)
        if e.type() == QEvent.Type.PaletteChange and hasattr(self, "saver"):
            QTimer.singleShot(0, self.recolor)

    def recolor(self):
        """Draw again what holds colors of its own."""
        p = self.current()
        if p:
            self.details.show_packet(p, self.engine.get(p.no - 1))
        self.summary.refresh(True)
        self.table.viewport().update()

    def key_settings(self):
        d = KeysDialog(self, self.keys.path, os.path.join(os.path.dirname(self.settings_path), "tls-keys.txt"))
        if d.exec():
            self.keys.path = d.path.text().strip()
            self.save_settings()

    def load_keys(self):
        try:
            return self.keys.load()
        except OSError as e:
            self.warn("The HTTPS key file could not be read", str(e))
            return {}

    def live_packet(self, p):
        """Runs on the decode thread for each stored packet."""
        self.log.write(p)
        self.rules.check(p)
        self.watch.check(p, self.engine.local)

    def end_live(self):
        """Call after the capture threads have stopped."""
        self.log.end()
        self.add_history(True)
        self.save_known()
        self.scheduled_report(True)

    def add_history(self, last=False):
        if last:
            self.history.end(self.engine, time.time())
        else:
            self.history.collect(self.engine, time.time())
        if self.history.problem:
            text, self.history.problem = self.history.problem, ""
            self.warn("Problem with the history", text)

    def forget_history(self):
        if QMessageBox.question(self, "Delete the history?", "This deletes all daily totals. It can't be undone.") == Buttons.Yes:
            try:
                self.history.forget()
            except (OSError, sqlite3.Error) as e:
                self.warn("The history was not deleted", str(e))
            self.summary.refresh(True)

    def sweep(self):
        """Clean up objects that refer to each other, such as closed windows. All other memory is freed right away."""
        begin = time.monotonic()
        full = begin >= self.next_sweep
        gc.collect(2 if full else 1)
        if full:  # Takes longer with many packets, so then it runs less often.
            self.next_sweep = begin + max(60, 500 * (time.monotonic() - begin))

    def scheduled_report(self, last=False):
        try:
            path = self.schedule.check(self.engine, self.title, time.time(), last)
        except OSError as e:
            return self.warn("Scheduled reports stopped", str(e))
        if path:
            self.statusBar().showMessage("Report saved to " + path, 6000)

    def report_settings(self):
        d = ReportDialog(self, self.schedule.settings)
        if d.exec():
            self.schedule.settings = d.result_settings
            if self.capture.running:
                self.schedule.begin(time.time())
            self.save_settings()

    def alarm_log(self, rule):
        if self.capture.running and not self.log.active:
            self.log.begin(self.capture.iface, now=True)
            self.statusBar().showMessage("The alarm “%s” started logging to disk." % rule, 6000)

    def open_logs(self):
        if self.logs_window is None:
            self.logs_window = LogsWindow(self, self.log.settings["folder"])
            self.logs_window.open_path.connect(self.open_file)
            self.logs_window.open_records.connect(lambda name, recs: self.load_records(name, lambda: recs))
        elif not self.logs_window.job:
            self.logs_window.folder = self.log.settings["folder"]
            self.logs_window.fill()
        self.logs_window.show()
        self.logs_window.raise_()
        return self.logs_window

    def open_send(self, packet=None):
        if not capture.has_access():
            return self.warn("Wavelength can't send yet", "Start a capture first. Sending needs the same permission.")
        d = SendWindow(self, [(self.iface.itemText(i), self.iface.itemData(i)) for i in range(self.iface.count())], self.iface.currentData(), packet)
        d.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        d.show()
        return d

    def open_slow(self):
        if not self.slow_window:
            self.slow_window = SlowWindow(self, self.engine, lambda: self.capture.running and not self.capture._far)
        self.slow_window.show()
        self.slow_window.raise_()
        self.slow_window.site.setFocus()

    def open_web(self):
        found = web.items(self.engine.snapshot(), self.load_keys())
        if not found:
            return self.warn("No web contents", "There is no readable web traffic with contents in these packets. "
                             "To read your own browser's HTTPS traffic, see Capture > HTTPS keys.")
        w = WebWindow(self, found)
        w.show_packets.connect(self.show_only)
        w.show()
        return w

    # ---- calls ----
    def call_buttons(self):
        chosen = self.calls.currentItem() is not None
        self.play_button.setEnabled(chosen or self.player.process is not None)
        self.wav_button.setEnabled(chosen)

    def call_tracks(self, number=0):
        number = number or self.calls.call_of(self.calls.currentItem())
        tracks = audio.call_tracks(self.engine.snapshot(), number)
        if not tracks:
            self.warn("This call can't be played", "Wavelength has no unencrypted PCMU or PCMA audio for it.")
        return tracks

    def play_call(self, *_, number=0):
        if self.player.process:
            return self.player.stop()
        tracks = self.call_tracks(number)
        if tracks:
            try:
                self.player.play(tracks)
            except OSError as e:
                self.warn("The call could not be played", str(e))

    def save_call(self, *_, number=0):
        tracks = self.call_tracks(number)
        path = tracks and QFileDialog.getSaveFileName(self, "Save audio", "call.wav", "Audio (*.wav)")[0]
        if path:
            self.write_call(path if path.lower().endswith(".wav") else path + ".wav", tracks)

    def write_call(self, path, tracks):
        try:
            with open(path, "wb") as f:
                audio.write_wav(f, tracks)
        except OSError as e:
            return self.warn("The audio was not saved", str(e))
        self.statusBar().showMessage("Audio saved to " + path, 6000)

    def call_menu(self, number, pos):
        m = QMenu(self)
        m.addAction("Stop" if self.player.process else "Play call", lambda: self.play_call(number=number))
        m.addAction("Save audio…", lambda: self.save_call(number=number))
        m.addAction("Show packets", lambda: self.show_only("call %d" % number))
        m.exec(pos)

    def save_known(self):
        try:
            self.watch.save()
        except OSError as e:
            self.statusBar().showMessage("Could not save the list of known devices. %s" % e, 6000)

    def save_settings(self):
        try:
            store.save(self.settings_path, {"log": self.log.settings, "watch": self.watch.settings,
                                            "report": self.schedule.settings, "keys": self.keys.path,
                                            "remote": self.remote, "history": self.history.settings, "packets": self.engine.limit, "look": self.look,
                                            "menubar": self.menubar.wanted, "told": self.told})
        except OSError as e:
            self.warn("The settings were not saved", str(e))

    def forget_known(self):
        if QMessageBox.question(self, "Learn again?", "Wavelength forgets all known devices, addresses and programs, and "
                                "learns what is normal during the next 5 minutes of capture.") == Buttons.Yes:
            try:
                self.watch.forget()
            except OSError as e:
                self.warn("The list was not saved", str(e))
            self.refresh_tab()

    def log_settings(self):
        d = LogDialog(self, self.log.settings)
        if d.exec():
            self.log.settings = d.result_settings
            self.save_settings()
            if self.capture.running:
                self.statusBar().showMessage("The new log settings apply from the next capture.", 6000)

    def show_logs(self):
        folder = self.log.settings["folder"]
        if not os.path.isdir(folder):
            return self.warn("There are no log files yet", "Turn on logging with Capture > Log to disk, then start a capture.")
        QDesktopServices.openUrl(QUrl.fromLocalFile(folder))

    def ask_access(self):
        box = QMessageBox(QMessageBox.Icon.Information, "Allow packet capture",
                          "macOS only lets administrators capture packets.", parent=self)
        box.setInformativeText(
            "Wavelength can give your account access to the capture devices. macOS will ask for your password.\n\n"
            "Until you restart, any program running under your account can then capture packets too.")
        go = box.addButton("Allow until restart", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(Buttons.Cancel)
        box.exec()
        if box.clickedButton() is not go:
            return
        cmd = capture.access_command()
        self.asking = QProcess(self)
        self.asking.finished.connect(self.access_answered)
        self.asking.start(cmd[0], cmd[1:])

    def access_answered(self, *_):
        said = bytes(self.asking.readAllStandardError()).decode("utf-8", "replace").strip()
        self.asking = None
        if capture.has_access():
            self.toggle()
        elif "-128" not in said:  # -128 means the user pressed Cancel.
            self.warn("Access was not granted", said or "macOS did not change the capture devices.")

    # ---- files ----
    def may_discard(self):
        if not self.unsaved or not self.engine.stats.totals["packets"] or self.log.complete:
            return True  # Nothing is lost if every packet is in the log files.
        self.reveal()
        b = QMessageBox.question(self, "Save captured packets?",
                                 "The packets you captured have not been saved. They will be lost if you go on.",
                                 Buttons.Save | Buttons.Discard | Buttons.Cancel, Buttons.Save)
        return b == Buttons.Discard or (b == Buttons.Save and self.save(reopen=True))

    def open_dialog(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open capture", "", "Captures (*.pcap *.pcapng *.cap);;All files (*)")
        if path:
            self.open_file(path)

    def open_file(self, path):
        def records():
            with open(path, "rb") as f:
                yield from capfile.read_packets(f)
        self.load_records(os.path.basename(path), records)

    def load_records(self, name, records):
        """Replace the buffer with the packets that records() yields, on another thread."""
        if self.loading:
            return
        if self.capture.running:
            self.capture.stop()
            self.end_live()
        if not self.may_discard():
            return

        def work():
            n, note = 0, ""
            try:
                for rec in records():
                    if not n:  # Keep the current packets until the new file proves readable.
                        self.engine.reset("file")
                    if n >= (self.engine.limit or MAX_PACKETS):
                        note = "Only the first %s packets were opened." % format(n, ",")
                        break
                    self.engine.ingest(*rec, False)
                    n += 1
                note = note or ("" if n else "The file has no packets in it.")
            except (OSError, capfile.CaptureFormatError) as e:
                note = str(e) + (" The %s packets before that point were opened." % format(n, ",") if n else "")
            self.load_result = (name, n, note)

        self.loading = threading.Thread(target=work, daemon=True)
        self.loading.start()

    def save(self, shown=False, reopen=False):
        """reopen: offer only formats that Wavelength can open again."""
        offer = {k: v for k, v in SAVE_AS.items() if not reopen or v.startswith(".pcap")}
        rows = list(self.model.rows) if shown else self.engine.snapshot()
        if not rows:
            self.warn("Nothing to save", "There are no packets %s." % ("in the table" if shown else "yet"))
            return False
        path, kind = QFileDialog.getSaveFileName(self, "Save packets", time.strftime("capture-%Y%m%d-%H%M%S.pcap"),
                                              ";;".join(offer))
        if not path:
            return False
        if not path.lower().endswith(tuple(offer.values())):
            path += offer.get(kind, ".pcap")
            if os.path.exists(path) and QMessageBox.question(
                    self, "Replace file?", "%s already exists." % os.path.basename(path)) != Buttons.Yes:
                return False
        return self.write(path, rows, shown)

    def write(self, path, rows, shown=False):
        kind = os.path.splitext(path)[1].lower()
        try:
            if kind in (".csv", ".txt"):
                with open(path, "w", newline="" if kind == ".csv" else None, encoding="utf-8") as f:
                    report.write_packets(f, rows, kind == ".txt")
                self.statusBar().showMessage("Exported %s packets to %s" % (format(len(rows), ","), path), 6000)
                return True  # A text export can't be opened again, so the packets still count as unsaved.
            with open(path, "wb") as f:
                w = capfile.NgWriter(f) if kind == ".pcapng" else capfile.Writer(f, rows[0].link)
                left = sum(not w.write(p.ts, p.link, p.data, p.length) for p in rows)
        except OSError as e:
            self.warn("Could not save the packets", str(e))
            return False
        if left:
            self.warn("Some packets were left out", "%d packets came from a different kind of network link, "
                      "and a pcap file can only hold one kind. Save as pcapng to keep them all." % left)
        if not shown and not self.capture.running:
            self.unsaved = False
        self.statusBar().showMessage("Saved %s packets to %s" % (format(len(rows) - left, ","), path), 6000)
        return True

    def export_report(self):
        if not self.engine.stats.totals["packets"]:
            return self.warn("Nothing to report", "There are no packets yet.")
        path, kind = QFileDialog.getSaveFileName(self, "Export report", time.strftime("wavelength-report-%Y%m%d-%H%M%S.html"),
                                                 "Web page (*.html);;Spreadsheet (*.csv)")
        if path:
            if not path.lower().endswith((".html", ".csv")):
                path += ".csv" if "csv" in kind else ".html"
            self.write_report(path)

    def write_report(self, path):
        try:
            report.save(path, self.engine, self.title)
        except OSError as e:
            return self.warn("Could not export the report", str(e))
        self.statusBar().showMessage("Report saved to " + path, 6000)

    def clear(self):
        if not self.loading and self.may_discard():
            self.add_history()
            self.engine.reset("live" if self.capture.running else "empty")
            self.unsaved = self.capture.running
            if not self.capture.running:
                self.title = ""
            self.tick()

    # ---- updates ----
    def apply_filter(self):
        try:
            self.filter_fn = compile_filter(self.filter.text())
        except FilterError as e:
            self.mark_filter(True)
            self.statusBar().showMessage("Filter not applied. %s" % e)
            return
        self.mark_filter(False)
        self.statusBar().clearMessage()
        self.epoch = None
        self.tick()

    def mark_filter(self, bad):
        self.filter.setProperty("bad", bad)
        self.filter.style().unpolish(self.filter)
        self.filter.style().polish(self.filter)

    def tick(self):
        e, loaded = self.engine, self.load_result  # Read first, so that the rows below include the end of the file.
        with e.lock:
            fresh, epoch = self.epoch != e.epoch, e.epoch
            new = e.snapshot(0 if fresh else self.last_no)
            first = e.packets[0].no if e.packets else e.next_no
        rows = [p for p in new if self.filter_fn(p)] if self.filter_fn else new
        bar = self.table.verticalScrollBar()
        follow = bar.value() >= bar.maximum() - 1
        if fresh:
            keep = self.current()
            self.epoch, self.last_no = epoch, 0
            self.model.replace(rows)
            if keep in rows:
                self.table.selectRow(rows.index(keep))
                follow = False
            else:
                self.details.clear()
                follow = self.capture.running
        else:
            self.model.append(rows)
            self.model.drop_before(first)
        if new:
            self.last_no = new[-1].no
        if follow and rows and self.capture.running:
            self.table.scrollToBottom()
        if loaded:
            (name, n, note), self.load_result, self.loading = loaded, None, None
            if n:
                self.title, self.unsaved = name, False
                if self.tabs.currentIndex() == SUMMARY:
                    self.tabs.setCurrentIndex(PACKETS)
            self.refresh_tab()
            if note:
                self.warn("Opened part of the file" if n else "Could not open the file", note)
        alerts = self.rules.take_alerts()
        if alerts:
            self.rules_view.add_alerts(alerts)
            self.unseen += len(alerts)
        if self.tabs.currentIndex() == RULES and self.rule_tabs.currentIndex() == 0:
            self.unseen = 0
        name = "Rules (%d new)" % self.unseen if self.unseen else "Rules"
        if self.tabs.tabText(RULES) != name:
            self.tabs.setTabText(RULES, name)
        if self.capture.error:
            msg, self.capture.error = self.capture.error, ""
            self.capture.stop()  # Waits for the last packets to be decoded.
            self.end_live()
            self.warn("Capture stopped", msg)
        if self.capture.running:
            self.scheduled_report()
        if self.log.problem:
            msg, self.log.problem = self.log.problem, ""
            self.warn("Logging stopped", msg)
        self.show_state()

    def show_state(self):
        e, c = self.engine, self.capture
        self.start_button.setText("Stop capture" if c.running else "Start capture")
        self.awake.set(c.running)
        self.menubar.show_state()
        for w in (self.iface, self.promisc):
            w.setEnabled(not c.running)
        self.setWindowTitle("Wavelength" + (": " + self.title if self.title else ""))
        text = "Opening file…" if self.loading else "Choose an interface and start a capture, or open a file."
        if c.running:
            sec = e.stats.last_second()
            text = "Capturing on %s. %d packets/s, %s received, %s sent" % (c.iface, sec[3], rate(sec[0]), rate(sec[1]))
        elif self.title and not self.loading:
            text = self.title
        lost = c.dropped + c.kernel_dropped
        if lost and e.source == "live":
            text += ". %s packets missed because traffic was too fast" % format(lost, ",")
        if e.ignored and e.source == "live":
            text += ". %s ignored by capture rules" % format(e.ignored, ",")
        if c.running and self.log.active:
            text += ". Logging to disk, %s" % human(self.log.written)
        self.state.setText(text)
        p = self.current()
        self.stream_button.setEnabled(bool(p and p.conn and p.has_ports))
        n, shown = len(e.packets), len(self.model.rows)
        self.counts.setText("%s packets" % format(n, ",") if shown == n else
                            "%s of %s packets shown" % (format(shown, ","), format(n, ",")))

    def refresh_tab(self):
        e, i = self.engine, self.tabs.currentIndex()
        if i == SUMMARY:
            self.summary.refresh()
        elif i == CONNS:
            with e.lock:
                rows, epoch = e.conn_rows(), e.epoch
            self.conns.refresh(rows, epoch)
        elif i == RULES:
            self.rules_view.watch_bar.refresh()
        elif i == CALLS:
            with e.lock:
                rows, epoch = e.call_rows(), e.epoch
            self.calls.refresh(rows, epoch)
        elif i == STATS and self.stat_tabs.currentIndex():
            view, make = self.stat_views[self.stat_tabs.currentIndex() - 1]
            with e.lock:
                table, epoch = make(e), e.epoch
            view.refresh(table, epoch)
            if GEO.problem:
                self.credit.setText(GEO.problem)
        elif i == STATS:
            line = e.timeline(self.capture.running)
            self.graph.set_data(line)
            self.pie.set_data(e.protocol_totals())
            t = e.stats.totals
            if self.capture.running:
                sec, when = e.stats.last_second(), "Now"
            else:
                bins = line[2] if line else [(0, 0, 0, 0)]
                sec, when = [sum(b[k] for b in bins) / len(bins) for k in range(4)], "Average"
            self.numbers.setText(
                "%s: <b>%.0f packets/s</b>, <b>%s</b> received, <b>%s</b> sent. &nbsp; Total: %s packets, %s."
                % (when, sec[3], rate(sec[0]), rate(sec[1]), format(t["packets"], ","),
                   human(t["in"] + t["out"] + t["pass"])))

    # ---- selection ----
    def current(self):
        i = self.table.currentIndex()
        return self.model.rows[i.row()] if i.isValid() and i.row() < len(self.model.rows) else None

    def select(self, now, _=None):
        if now.isValid():
            p = self.model.rows[now.row()]
            self.details.show_packet(p, self.engine.get(p.no - 1))
            self.show_state()

    def go_to(self, p):
        if p is None or self.engine.get(p.no) is not p:
            return self.warn("That packet is gone", "It has left the buffer or was cleared.")
        if self.filter_fn and not self.filter_fn(p):
            self.show_only("")
        self.tick()
        self.tabs.setCurrentIndex(PACKETS)
        if p in self.model.rows:
            self.table.selectRow(self.model.rows.index(p))
            self.table.scrollTo(self.table.currentIndex(), QAbstractItemView.ScrollHint.PositionAtCenter)

    def show_only(self, text):
        self.filter.setText(text)
        self.typing.stop()
        self.apply_filter()
        self.tabs.setCurrentIndex(PACKETS)

    def packet_menu(self, pos):
        i = self.table.indexAt(pos)
        if not i.isValid():
            return
        p = self.model.rows[i.row()]
        m = QMenu(self)
        for title, change in (("Show only", lambda x: self.show_only(x)), ("Hide", lambda x: self.narrow("not " + x)),
                              ("Add to filter", self.narrow)):
            sub = m.addMenu(title)
            for label, expr in self.quick_filters(p):
                sub.addAction(label, lambda change=change, expr=expr: change(expr))
        sub = m.addMenu("Ignore in captures")
        for label, expr in self.quick_filters(p):
            if not expr.startswith(("conn ", "call ")):
                sub.addAction(label, lambda expr=expr: self.ignore(expr))
        m.addSeparator()
        for a in dict.fromkeys((p.src, p.dst)):
            if a:
                m.addAction("Name %s…" % a, lambda a=a: self.name_address(a))
        m.addSeparator()
        a = m.addAction("Follow %s stream" % ("UDP" if "udp" in p.protos else "TCP"),
                        lambda: self.follow(p.conn.id))
        a.setEnabled(p.conn is not None and p.has_ports)
        m.addAction("Send again…", lambda: self.open_send(p))
        m.addAction("Copy bytes as hex", lambda: QGuiApplication.clipboard().setText(p.data.hex(" ")))
        m.exec(self.table.viewport().mapToGlobal(pos))

    @staticmethod
    def quick_filters(p):
        """[(label, filter)] for everything a packet can be filtered by."""
        out = []
        if p.conn:
            out.append(("This connection", "conn %d" % p.conn.id))
        if p.call:
            out.append(("This call", "call %d" % p.call))
        is_ip = p.conn or p.proto == "ARP"
        for a in dict.fromkeys((p.src, p.dst)):
            if a:
                out.append(("Address " + BOOK.full(a), ("ip " if is_ip else "mac ") + a))
        if is_ip:
            out += [("From " + BOOK.full(p.src), "src " + p.src), ("To " + BOOK.full(p.dst), "dst " + p.dst)]
        if p.has_ports:
            out += [("Port %d" % n, "port %d" % n) for n in dict.fromkeys((p.sport, p.dport))]
        if p.proto.lower() in PROTOCOLS:
            out.append(("Protocol " + p.proto, p.proto.lower()))
        if p.conn and p.conn.process:
            out.append(("Program " + p.conn.process, "process " + quote(p.conn.process)))
        if p.conn and p.conn.host:
            out.append(("Host " + p.conn.host, "host " + quote(p.conn.host)))
        for g in dict.fromkeys(GEO.find(a) for a in (p.src, p.dst)):
            if g.code:
                out.append(("Country " + g.country, "country " + g.code))
            if g.owner:
                out.append(("Network owner " + g.owner, "owner AS%d" % g.asn))
        return out

    def narrow(self, expr):
        """Add a condition to the current filter."""
        now = self.filter.text().strip()
        try:
            compile_filter(now)
        except FilterError:
            now = ""  # It isn't in effect, so there is nothing to add to.
        if re.search(r"\bor\b|\|\|", now, re.I):
            now = "(%s)" % now
        self.show_only("%s and %s" % (now, expr) if now else expr)

    def ignore(self, expr):
        self.tabs.setCurrentIndex(RULES)
        self.rule_tabs.setCurrentIndex(1)
        self.gate_view.add(expr)

    # ---- names ----
    def name_address(self, address):
        name, ok = QInputDialog.getText(self, "Name an address", "Name for %s. Leave it empty to remove the name." % address,
                                        text=BOOK.of(address))
        if ok:
            self.set_name(address, name)

    def set_name(self, address, name):
        try:
            BOOK.set(address, name)
        except (ValueError, OSError) as e:
            return self.warn("The name was not saved", str(e))
        self.renamed()

    def edit_names(self):
        if NamesDialog(self, BOOK).exec():
            self.renamed()

    def renamed(self):
        self.model.renamed()
        if self.filter_fn and re.search(r"\bname\b", self.filter.text(), re.I):
            self.apply_filter()
        self.refresh_tab()

    # ---- search ----
    def open_find(self):
        self.tabs.setCurrentIndex(PACKETS)
        self.find.show()
        self.find.field.setFocus()
        self.find.field.selectAll()

    def needle(self):
        """What to look for, or None after telling the user what is wrong."""
        if self.find.isHidden():
            self.open_find()
        try:
            text, raw = self.find.needle()
        except ValueError:
            self.find.note.setText("Write bytes as pairs, such as 16 03 01")
            return None
        self.find.note.setText("" if raw else "Enter something to find")
        return (text, raw) if raw else None

    def find_next(self, way):
        want = self.needle()
        if not want:
            return
        text, raw = want
        rows, n = self.model.rows, len(self.model.rows)
        i = self.table.currentIndex()
        start = i.row() if i.isValid() else (-1 if way > 0 else n)
        for k in range(1, n + 1):
            row = start + way * k
            p = rows[row % n]
            at = (p.data.lower() if text else p.data).find(raw)
            if at < 0 and not (text and text in p.info.lower()):
                continue
            self.table.selectRow(row % n)
            self.table.scrollTo(self.table.currentIndex(), QAbstractItemView.ScrollHint.PositionAtCenter)
            if at >= 0:
                self.details.hex.highlight(at, at + len(raw))
            else:
                self.details.hex.highlight(None, None)
            self.find.note.setText("Packet %s%s%s" % (format(p.no, ","), "" if 0 <= row < n else ", search wrapped around",
                                                      "" if at >= 0 else ", in the Info column"))
            return
        self.find.note.setText("No match")

    def find_all(self):
        want = self.needle()
        if want:
            self.show_only("text " + quote(want[0]) if want[0] is not None else 'hex "%s"' % want[1].hex(" "))

    def conn_menu(self, pos):
        it = self.conns.itemAt(pos)
        if not it:
            return
        flt, cid = (it.data(0, Qt.ItemDataRole.UserRole + k) for k in (1, 2))
        m = QMenu(self)
        if cid:
            m.addAction("Follow stream", lambda: self.follow(cid))
        m.addAction("Show packets", lambda: self.show_only(flt))
        m.addAction("Hide packets", lambda: self.narrow("not (%s)" % flt))
        m.addSeparator()
        for a in re.findall(r"\bip (\S+)", flt):
            m.addAction("Name %s…" % a, lambda a=a: self.name_address(a))
        m.exec(self.conns.viewport().mapToGlobal(pos))

    def follow_selected(self):
        p = self.current()
        if p and p.conn and p.has_ports:
            return self.follow(p.conn.id)

    def follow(self, cid):
        r = self.engine.stream(cid)
        if not r:
            return self.warn("Nothing to show", "The packets of this connection have left the buffer.")
        note = None
        if r[0]["app"] == "TLS":
            keys = self.load_keys()
            clear, problem = tls.decrypt(r[1], keys) if keys else ([], "")
            if clear:
                r, note = (r[0], clear, r[2]), problem
        elif r[0]["app"] == "QUIC":
            keys = self.load_keys()
            clear, problem, cut = web.quic_text([p for p in self.engine.snapshot() if p.conn and p.conn.id == cid], keys) if keys else ([], "", False)
            if clear:
                r, note = (r[0], clear, cut), problem
        w = StreamWindow(self, *r, note)
        w.show()
        return w

    def warn(self, title, text):
        if self.hidden():
            self.reveal()
        box = QMessageBox(QMessageBox.Icon.Warning, title, title, Buttons.Ok, self)
        box.setInformativeText(text)
        box.open()

    # ---- closing, and the menu bar ----
    def closeEvent(self, e):
        if not self.quitting and self.capture.running and self.menubar.on:
            e.ignore()
            if self.told or self.ask_background():
                self.hide()
            return
        if self.finish():
            e.accept()
            QTimer.singleShot(0, QApplication.instance().quit)
        else:
            e.ignore()

    def ask_background(self):
        """The first time, say what closing the window does."""
        box = QMessageBox(QMessageBox.Icon.Question, "Keep capturing?", "Keep capturing with the window closed?", parent=self)
        box.setInformativeText("Wavelength stays in the menu bar, where you can open it again, stop the capture or quit.")
        keep = box.addButton("Keep capturing", QMessageBox.ButtonRole.AcceptRole)
        leave = box.addButton("Quit", QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(Buttons.Cancel)
        box.setDefaultButton(keep)
        box.exec()
        if box.clickedButton() is leave:
            QTimer.singleShot(0, self.quit)
        elif box.clickedButton() is keep:
            self.told = True
            self.save_settings()
            return True
        return False

    def finish(self):
        """Stop and store everything. False if the user wants to stay."""
        if self.quitting:
            return True
        if self.capture.running:
            self.capture.stop()
            self.end_live()
        if not self.may_discard():
            return False
        self.quitting = True
        self.shutdown()
        return True

    def quit(self):
        if self.finish():
            self.close()
            QApplication.instance().quit()

    def eventFilter(self, thing, e):
        """Quit in the Dock and logging out come in here. Without this they would only hide the window."""
        if e.type() == QEvent.Type.Quit and thing is QApplication.instance() and not self.finish():
            e.ignore()
            return True
        return False

    def hidden(self):
        return self.started and not self.isVisible()

    def showEvent(self, e):
        super().showEvent(e)
        self.started = True

    def reveal(self):
        if not self.isVisible():
            self.show()
            self.refresh_tab()
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.raise_()
        self.activateWindow()

    def app_state(self, state):
        """A click on the Dock icon brings the window back."""
        if state == Qt.ApplicationState.ApplicationActive and self.hidden() and not self.quitting and not any(
                w.isVisible() for w in QApplication.topLevelWidgets() if w.isWindow() and not isinstance(w, QMenu)):
            self.reveal()

    def set_menubar(self):
        self.menubar.set(not self.menubar.wanted)
        self.save_settings()

    def shutdown(self):
        self.capture.stop()
        self.end_live()
        self.player.stop()
        if self.logs_window:
            self.logs_window.stopping.set()
        for t in (self.timer, self.slow, self.saver, self.adder, self.sweeper, self.typing):
            t.stop()
        self.awake.set(False)
        self.menubar.icon.hide()
        QApplication.instance().removeEventFilter(self)
        self.history.close()


def check():
    """Decode the sample without opening a window. The app build uses this to test the result."""
    with open(SAMPLE, "rb") as f:
        recs = list(capfile.read_packets(f))
    names = {n[0] for _, link, data, _ in recs[:300] for n in tree.build(link, data)}
    missing = {"Ethernet", "IPv4", "TCP", "UDP", "DNS", "TLS", "HTTP Request"} - names
    if not GEO.find("8.8.8.8").owner:
        missing.add("network owner data")
    print("Interfaces:", ", ".join(name for name, _ in capture.interfaces()))
    print("Decoders missing: " + ", ".join(sorted(missing)) if missing else "Decoders work.")
    return 1 if missing else 0


def main():
    if "--check" in sys.argv:
        return check()
    app = QApplication(sys.argv)
    app.setApplicationName("Wavelength")
    if not getattr(sys, "frozen", False):  # The packaged app gets its icon from macOS.
        app.setWindowIcon(QIcon(LOGO))
    problem = store.adopt()
    w = MainWindow()
    if problem:
        w.warn("Your old settings were not loaded", problem)
    # Python can run this handler in the middle of a repaint, where closing the window crashes Qt.
    # The zero timer puts it off until the event loop is free.
    signal.signal(signal.SIGINT, lambda *_: QTimer.singleShot(0, w.quit))
    app.setQuitOnLastWindowClosed(False)  # The main window decides, since it can live in the menu bar.
    w.show()
    args = [a for a in app.arguments()[1:] if not a.startswith("-")]
    if args:
        w.open_file(args[0])
    code = app.exec()
    w.shutdown()
    # Destroy the window while Qt is still running. Leaving it to Python's exit can crash.
    shiboken6.delete(w)
    return code
