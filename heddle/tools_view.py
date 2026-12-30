"""Windows for log files and for files rebuilt from web traffic, and the call player."""
import os
import tempfile
import threading
import time

from PySide6.QtCore import QObject, QProcess, Qt, QTimer, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QDialog, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
                               QPlainTextEdit, QPushButton, QSplitter, QStackedWidget, QTreeWidget, QVBoxLayout)

from . import audio, logs, web
from .filters import FilterError, compile_filter
from .summary import human
from .views import Row, hexdump, mono

Role = Qt.ItemDataRole
CAPTURES = (".pcap", ".pcapng", ".cap")


def _list(heads, widths, name):
    t = QTreeWidget()
    t.setHeaderLabels(heads)
    t.setRootIsDecorated(False)
    t.setAlternatingRowColors(True)
    t.setUniformRowHeights(True)
    t.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
    t.setSortingEnabled(True)
    t.setAccessibleName(name)
    for i, w in enumerate(widths):
        t.header().resizeSection(i, w)
    return t


def _buttons(row, *pairs):
    out = []
    for text, fn in pairs:
        b = QPushButton(text)
        b.setAutoDefault(False)
        b.clicked.connect(lambda _=False, fn=fn: fn())
        row.addWidget(b)
        out.append(b)
    return out


class LogsWindow(QDialog):
    open_path = Signal(str)
    open_records = Signal(str, object)

    def __init__(self, parent, folder):
        super().__init__(parent)
        self.setWindowTitle("Log files")
        self.resize(900, 560)
        self.folder, self.extra, self.job, self.outcome = folder, [], None, None
        self.stopping, self.now = threading.Event(), ""
        self.list = _list(["File", "First packet", "Size", "Matches", "Note"], (360, 150, 90, 90, 160), "Log files")
        self.list.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.list.itemDoubleClicked.connect(lambda it, _: self.open_path.emit(it.data(0, Role.UserRole + 1)))
        self.field = QLineEdit()
        self.field.setPlaceholderText('Search with any filter, for example: host example.com, or text "invoice"')
        self.field.setAccessibleName("Search log files")
        self.field.returnPressed.connect(self.search)
        self.note = QLabel("Select files to work with, or select none to search them all.")
        self.note.setWordWrap(True)
        top, low = QHBoxLayout(), QHBoxLayout()
        top.addWidget(self.field, 1)
        self.busy_off = _buttons(top, ("Search", self.search))
        (self.stop_button,) = _buttons(top, ("Stop", self.stopping.set))
        self.busy_off += _buttons(low, ("Open", self.open_one), ("Join…", self.join), ("Split…", self.split),
                                  ("Add files…", self.add), ("Refresh", self.fill))
        low.addStretch()
        box = QVBoxLayout(self)
        box.addLayout(top)
        box.addWidget(self.list)
        box.addWidget(self.note)
        box.addLayout(low)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll)
        self._busy(False)
        self.fill()

    def _busy(self, on):
        for b in self.busy_off:
            b.setEnabled(not on)
        self.stop_button.setEnabled(on)

    def fill(self):
        try:
            found = [os.path.join(self.folder, n) for n in os.listdir(self.folder) if n.lower().endswith(CAPTURES)]
        except OSError:
            found = []
        self.list.setSortingEnabled(False)
        self.list.clear()
        for path in dict.fromkeys(found + self.extra):
            size, first, problem = logs.about(path)
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(first)) if first is not None else ""
            it = Row(self.list)
            it.fill([(os.path.basename(path), os.path.basename(path)), (when, when), (human(size), size), ("", -1), (problem, problem)])
            it.setData(0, Role.UserRole + 1, path)
            it.setToolTip(0, path)
        self.list.setSortingEnabled(True)

    def paths(self, needed=0, what=""):
        """Selected files, oldest first. Tells the user and returns None if there are too few."""
        got = [it for it in self.list.selectedItems()]
        if len(got) < needed:
            self.note.setText(what)
            return None
        got = got or [self.list.topLevelItem(i) for i in range(self.list.topLevelItemCount())]
        return [it.data(0, Role.UserRole + 1) for it in sorted(got, key=lambda it: it.text(1))]

    def add(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Add capture files", "", "Captures (*.pcap *.pcapng *.cap)")
        self.extra += paths
        self.fill()

    def open_one(self):
        paths = self.paths(1, "Select a file to open.")
        if paths:
            self.open_path.emit(paths[0])

    # ---- work on another thread ----
    def _run(self, work, finish):
        if self.job:
            return
        self.stopping.clear()

        def job():
            try:
                self.outcome = (finish, work())
            except (OSError, ValueError, logs.capfile.CaptureFormatError) as e:
                self.outcome = (self.note.setText, str(e))
        self.job = threading.Thread(target=job, daemon=True)
        self._busy(True)
        self.job.start()
        self.timer.start(100)

    def _poll(self):
        if self.outcome is None:
            if self.now:
                self.note.setText("Reading %s…" % os.path.basename(self.now))
            return
        (finish, result), self.outcome, self.job, self.now = self.outcome, None, None, ""
        self.timer.stop()
        self._busy(False)
        finish(result)

    def search(self):
        text, paths = self.field.text(), self.paths()
        if not text.strip():
            return self.note.setText("Enter a filter to search for.")
        try:
            compile_filter(text)
        except FilterError as e:
            return self.note.setText(str(e))

        def finish(r):
            for i in range(self.list.topLevelItemCount()):
                it = self.list.topLevelItem(i)
                n = r.counts.get(it.data(0, Role.UserRole + 1))
                it.setText(3, "" if n is None else format(n, ","))
                it.setData(3, Role.UserRole, -1 if n is None else n)
            says = "%s packets found in %d of %d files." % (format(len(r.records), ","), sum(map(bool, r.counts.values())), len(paths))
            if self.stopping.is_set():
                says = "Stopped. " + says
            if r.full:
                says += " The search stopped there, because that is the most Wavelength can show."
            self.note.setText(" ".join([says] + r.problems))
            if r.records and not self.stopping.is_set():
                self.open_records.emit("Search: " + text.strip()[:60], r.records)
        self._run(lambda: logs.search(paths, text, self.stopping.is_set, lambda p: setattr(self, "now", p)), finish)

    def join(self):
        paths = self.paths(2, "Select two or more files to join.")
        if not paths:
            return
        target, _ = QFileDialog.getSaveFileName(self, "Join files", os.path.join(self.folder, "joined.pcapng"), "pcapng capture (*.pcapng)")
        if target:
            self.join_to(paths, target if target.endswith(".pcapng") else target + ".pcapng")

    def join_to(self, paths, target):
        def finish(n):
            self._made(target)
            self.note.setText("Joined %s packets into %s." % (format(n, ","), os.path.basename(target)) if n else "Nothing was joined.")
        self._run(lambda: logs.join(paths, target, self.stopping.is_set), finish)

    def split(self):
        paths = self.paths(1, "Select a file to split.")
        if not paths:
            return
        mb, ok = QInputDialog.getInt(self, "Split file", "Largest size of each part, in MB", 10, 1, 100_000)
        folder = ok and QFileDialog.getExistingDirectory(self, "Folder for the parts", os.path.dirname(paths[0]))
        if folder:
            self.split_to(paths[0], folder, mb)

    def split_to(self, path, folder, mb):
        def finish(made):
            self._made(*made)
            self.note.setText("Made %d files. The original was not changed." % len(made))
        self._run(lambda: logs.split(path, folder, mb * 1_000_000, self.stopping.is_set), finish)

    def _made(self, *paths):
        self.extra += [p for p in paths if os.path.exists(p)]
        self.fill()

    def closeEvent(self, e):
        self.stopping.set()
        super().closeEvent(e)


class WebWindow(QDialog):
    """Files from HTTP traffic. Pages are shown as source and never run or loaded."""
    show_packets = Signal(str)

    def __init__(self, parent, items):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle("Web contents")
        self.resize(980, 640)
        self.items = items
        self.list = _list(["Host", "Address", "Method", "Status", "Type", "Size", "Note"], (170, 300, 65, 60, 130, 80, 200), "Web contents")
        for i, x in enumerate(items):
            it = Row(self.list)
            note = x.note or ("" if x.complete else "Incomplete")
            it.fill([(x.host, x.host), (x.path, x.path), (x.method, x.method), (x.status, x.status), (x.kind, x.kind),
                     (human(len(x.data)), len(x.data)), (note, note)])
            it.setData(0, Role.UserRole + 1, i)
        self.list.currentItemChanged.connect(self._show)
        self.list.itemDoubleClicked.connect(lambda it, _: self.show_packets.emit("conn %d" % self.item(it).conn))
        self.text = QPlainTextEdit(readOnly=True)
        self.text.setFont(mono())
        self.picture = QLabel(alignment=Qt.AlignmentFlag.AlignCenter)
        self.preview = QStackedWidget()
        self.preview.addWidget(self.text)
        self.preview.addWidget(self.picture)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.list)
        split.addWidget(self.preview)
        row = QHBoxLayout()
        row.addWidget(QLabel("%d item%s. HTTPS is only included if Capture > HTTPS keys is set up." % (len(items), "" if len(items) == 1 else "s")))
        row.addStretch()
        _buttons(row, ("Save selected…", lambda: self._save([self.item(i) for i in self.list.selectedItems()])),
                 ("Save all…", lambda: self._save(self.items)))
        box = QVBoxLayout(self)
        box.addWidget(split)
        box.addLayout(row)
        if items:
            self.list.setCurrentItem(self.list.topLevelItem(0))

    def item(self, row):
        return self.items[row.data(0, Role.UserRole + 1)]

    def _show(self, now, _):
        if not now:
            return
        x = self.item(now)
        if x.kind in ("image/png", "image/jpeg", "image/gif") and len(x.data) < 10_000_000:
            p = QPixmap()
            if p.loadFromData(x.data):
                if p.width() > 900 or p.height() > 400:
                    p = p.scaled(900, 400, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
                self.picture.setPixmap(p)
                return self.preview.setCurrentIndex(1)
        part = x.data[:200_000]
        is_text = x.kind.startswith("text/") or any(k in x.kind for k in ("json", "xml", "javascript", "urlencoded"))
        self.text.setPlainText("".join(c if c.isprintable() or c in "\n\t" else "." for c in part.decode("utf-8", "replace").replace("\r\n", "\n"))
                               if is_text else hexdump(part[:20_000]))
        self.preview.setCurrentIndex(0)

    def _save(self, items):
        folder = items and QFileDialog.getExistingDirectory(self, "Folder for the files")
        if folder:
            self.save_to(folder, items)

    def save_to(self, folder, items):
        """Never replaces a file. Returns the paths."""
        made = []
        try:
            taken = {n.lower() for n in os.listdir(folder)}
            for x in items:
                name = web.file_name(x, taken)
                with open(os.path.join(folder, name), "xb") as f:
                    f.write(x.data)
                taken.add(name.lower())
                made.append(os.path.join(folder, name))
        except OSError as e:
            self.parent().warn("Not all files were saved", str(e))
        return made


class Player(QObject):
    """Plays one call at a time with afplay, which is part of macOS."""
    changed = Signal(bool)

    def __init__(self, parent):
        super().__init__(parent)
        self.process, self.path = None, ""

    def play(self, tracks):
        self.stop()
        fd, self.path = tempfile.mkstemp(".wav", "wavelength-call-")  # Only this user can read it.
        with os.fdopen(fd, "wb") as f:
            audio.write_wav(f, tracks)
        self.process = QProcess(self)
        self.process.finished.connect(self._ended)
        self.process.errorOccurred.connect(self._ended)
        self.process.start("/usr/bin/afplay", [self.path])
        self.changed.emit(True)

    def stop(self):
        if self.process:
            p = self.process
            p.blockSignals(True)
            p.kill()
            p.waitForFinished(2000)
            self._ended()

    def _ended(self, *_):
        self.process = None
        if self.path:
            try:
                os.remove(self.path)
            except OSError:
                pass
            self.path = ""
        self.changed.emit(False)
