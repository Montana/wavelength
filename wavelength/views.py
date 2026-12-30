"""Packet table, packet details, connections and stream windows."""
import time
from bisect import bisect_right

from PySide6.QtCore import QEvent, QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QFont, QGuiApplication, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (QTableView, QDialog, QFileDialog, QHBoxLayout, QComboBox, QHeaderView, QLabel, QLineEdit, QMenu, QMessageBox, QPlainTextEdit,
                               QPushButton, QSplitter, QTabWidget, QTextEdit, QTreeWidget,
                               QToolTip, QTreeWidgetItem, QVBoxLayout)

from . import theme, tree
from .geo import GEO
from .names import BOOK
from .summary import human

Role = Qt.ItemDataRole
DIRS = {"in": "In", "out": "Out", "pass": ""}


def mono():
    f = QFont("Menlo", 11)
    f.setStyleHint(QFont.StyleHint.Monospace)
    f.setFixedPitch(True)
    return f


def clock(ts):
    return time.strftime("%H:%M:%S", time.localtime(ts)) + ".%03d" % (ts % 1 * 1000)


def hexdump(data, base=0):
    out = []
    for i in range(0, len(data), 16):
        b = data[i:i + 16]
        out.append("%06x  %-48s  %s" % (base + i, " ".join("%02x" % x for x in b[:8]) + "  " +
                   " ".join("%02x" % x for x in b[8:]), "".join(chr(x) if 32 <= x < 127 else "." for x in b)))
    return "\n".join(out)


def place(ip):
    """Country and owner of an address as one line, or an empty string."""
    g = GEO.find(ip)
    return ", ".join(x for x in (g.owner and "%s (AS%d)" % (g.owner, g.asn), g.country) if x)


class PacketModel(QAbstractTableModel):
    HEAD = ["No.", "Time", "", "Protocol", "Source", "Port", "Destination", "Port", "Length", "Process", "Info"]

    def __init__(self):
        super().__init__()
        self.rows = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEAD)

    def headerData(self, i, way, role=Role.DisplayRole):
        if way == Qt.Orientation.Horizontal and role == Role.DisplayRole:
            return self.HEAD[i]
        if way == Qt.Orientation.Horizontal and role == Role.TextAlignmentRole:
            return (Qt.AlignmentFlag.AlignRight if i in (0, 8) else Qt.AlignmentFlag.AlignLeft) | Qt.AlignmentFlag.AlignVCenter

    def data(self, index, role=Role.DisplayRole):
        p, c = self.rows[index.row()], index.column()
        if role == Role.DisplayRole:
            if c == 0:
                return str(p.no)
            if c == 1:
                return clock(p.ts)
            if c == 2:
                return DIRS[p.dir]
            if c == 3:
                return p.proto
            if c in (4, 6):
                return BOOK.label(p.src if c == 4 else p.dst)
            if c in (5, 7):
                return str(p.sport if c == 5 else p.dport) if p.has_ports else ""
            if c == 8:
                return str(p.length)
            if c == 9:
                return p.conn.process if p.conn else ""
            return p.info
        if role == Role.ToolTipRole and c in (4, 6):
            ip = p.src if c == 4 else p.dst
            return "\n".join(x for x in (BOOK.full(ip), place(ip)) if x)
        if role == Role.BackgroundRole and c == 3:
            return theme.TINTS.get(p.proto, theme.OTHER_TINT)
        if role == Role.ForegroundRole:
            return theme.WAYS[p.dir]
        if role == Role.TextAlignmentRole and c in (0, 8):
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter

    def renamed(self):
        """Address names have changed."""
        if self.rows:
            self.dataChanged.emit(self.index(0, 4), self.index(len(self.rows) - 1, 6))

    def replace(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def append(self, rows):
        if rows:
            n = len(self.rows)
            self.beginInsertRows(QModelIndex(), n, n + len(rows) - 1)
            self.rows += rows
            self.endInsertRows()

    def drop_before(self, no):
        """Forget rows whose packets have left the buffer."""
        n = bisect_right(self.rows, no - 1, key=lambda p: p.no)
        if n:
            self.beginRemoveRows(QModelIndex(), 0, n - 1)
            del self.rows[:n]
            self.endRemoveRows()


class PacketTable(QTableView):
    """Drawing asks Python for a thousand values, and each one would wait behind the thread that decodes packets.
    Holding the engine's lock makes that thread wait instead. The capture's reader keeps new packets meanwhile."""

    def __init__(self, lock):
        super().__init__()
        self.lock = lock

    def paintEvent(self, e):
        with self.lock:
            super().paintEvent(e)


class HexView(QPlainTextEdit):
    picked = Signal(int)

    def __init__(self):
        super().__init__()
        self.setReadOnly(True)
        self.setFont(mono())
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.setAccessibleName("Packet bytes")
        self.size = 0

    def show_bytes(self, data, layers=()):
        """Show bytes, coloring each (start, end, color) range."""
        self.size = len(data)
        self.setPlainText(hexdump(data))
        self.setExtraSelections([])
        for start, end, color in layers:
            fmt = QTextCharFormat()
            fmt.setForeground(color)
            for cur in self._spans(start, end):
                cur.setCharFormat(fmt)

    def _spans(self, start, end):
        """Cursors over the hex and text columns for a byte range, line by line."""
        doc, hexcol = self.document(), lambda k: 8 + k * 3 + (k >= 8)
        for line in range(start // 16, (end - 1) // 16 + 1):
            a, b = max(start, line * 16) % 16, (min(end, line * 16 + 16) - 1) % 16
            base = doc.findBlockByNumber(line).position()
            for x, y in ((hexcol(a), hexcol(b) + 2), (58 + a, 59 + b)):
                cur = QTextCursor(doc)
                cur.setPosition(base + x)
                cur.setPosition(base + y, QTextCursor.MoveMode.KeepAnchor)
                yield cur

    def mouseReleaseEvent(self, e):
        super().mouseReleaseEvent(e)
        cur = self.textCursor()
        if cur.hasSelection():
            return
        col = cur.positionInBlock()
        if 8 <= col < 56:
            k = (col - 8) // 3 if col < 32 else (col - 9) // 3
        elif col >= 58:
            k = col - 58
        else:
            return
        at = cur.blockNumber() * 16 + min(k, 15)
        if at < self.size:
            self.picked.emit(at)

    def highlight(self, start, end):
        marks = []
        fmt = QTextCharFormat()
        fmt.setBackground(self.palette().highlight())
        fmt.setForeground(self.palette().highlightedText())
        if start is not None and end > start:
            for cur in self._spans(start, end):
                sel = QTextEdit.ExtraSelection()
                sel.cursor, sel.format = cur, fmt
                marks.append(sel)
            cur = QTextCursor(self.document().findBlockByNumber(start // 16))
            self.setTextCursor(cur)
            self.ensureCursorVisible()
        self.setExtraSelections(marks)


class Details(QSplitter):
    """Protocol tree beside the bytes. Selecting in either one selects in the other."""
    find_bytes = Signal(bytes)

    def __init__(self):
        super().__init__(Qt.Orientation.Horizontal)
        self.tree, self.hex, self.open, self.data = QTreeWidget(), HexView(), {}, b""
        self.tree.setHeaderLabels(["Field", "Value"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setAccessibleName("Protocol tree")
        self.tree.header().resizeSection(0, 230)
        self.addWidget(self.tree)
        self.addWidget(self.hex)
        self.setSizes([520, 700])
        self.tree.currentItemChanged.connect(self._selected)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._menu)
        self.tree.itemExpanded.connect(lambda i: self._remember(i, True))
        self.tree.itemCollapsed.connect(lambda i: self._remember(i, False))
        self.hex.picked.connect(self._pick)

    def _remember(self, item, is_open):
        if not item.parent():  # Keep the same layers open from packet to packet.
            self.open[item.text(0)] = is_open

    def clear(self):
        self.tree.clear()
        self.hex.show_bytes(b"")

    def _about(self, p, previous):
        """What Wavelength knows about the packet beyond its bytes."""
        rows = [("Number", format(p.no, ",")), ("Time", time.strftime("%Y-%m-%d ", time.localtime(p.ts)) + clock(p.ts))]
        if previous:
            rows.append(("After previous packet", "%.6f s" % (p.ts - previous.ts)))
        rows += [("Direction", {"in": "Received", "out": "Sent", "pass": "Between other devices, or within the local network"}[p.dir]),
                 ("Size", "%d bytes" % p.length), ("Captured", "%d bytes" % len(p.data))]
        c = p.conn
        if c:
            rows.append(("Connection", "%d, with %s" % (c.id, c.host or c.remote)))
            for label, ip in (("Source", p.src), ("Destination", p.dst)):
                if BOOK.of(ip):
                    rows.append((label + " name", BOOK.of(ip)))
                if place(ip):
                    rows.append((label + " network", place(ip)))
            if p.call:
                rows.append(("Call", "%d, see the Calls tab" % p.call))
            if c.process:
                rows.append(("Process", "%s (PID %d)" % (c.process, c.pid)))
        return ("Packet", "%s, %d bytes" % (p.proto, p.length), None, None, [(a, b, None, None, []) for a, b in rows])

    def _menu(self, pos):
        it = self.tree.itemAt(pos)
        m = QMenu(self)
        if it:
            m.addAction("Copy value", lambda: QGuiApplication.clipboard().setText(it.text(1)))
            start, end = it.data(0, Role.UserRole) or (None, None)
            if start is not None and 0 < end - start <= 64:
                m.addAction("Show packets with the same bytes", lambda: self.find_bytes.emit(self.data[start:end]))
            m.addSeparator()
        m.addAction("Expand all", self.tree.expandAll)
        m.addAction("Collapse all", self.tree.collapseAll)
        m.exec(self.tree.viewport().mapToGlobal(pos))

    def show_packet(self, p, previous=None):
        self.clear()
        nodes = [self._about(p, previous)] + tree.for_packet(p)
        self.data = p.data
        # Contents keep the default color, which also keeps very large packets quick to draw.
        self.hex.show_bytes(p.data, [(a, b, c) for n, _, a, b, _ in nodes if a is not None and b > a
                                     and (c := theme.layer_color(n)) != theme.LAYERS[3]])
        bold = QFont()
        bold.setBold(True)

        def add(parent, node):
            label, value, start, end, kids = node
            it = QTreeWidgetItem(parent, [label, value])
            it.setToolTip(1, value)
            it.setData(0, Role.UserRole, (start, end))
            for k in kids:
                add(it, k)
            return it

        for i, n in enumerate(nodes):
            it = add(self.tree, n)
            it.setFont(0, bold)
            it.setForeground(0, theme.layer_color(n[0]))
            it.setExpanded(self.open.get(n[0], i == len(nodes) - 1))
        if len(p.data) < p.length:
            QTreeWidgetItem(self.tree, ["Not captured", "%d more bytes" % (p.length - len(p.data))])

    def _selected(self, item, _):
        if item:
            self.hex.highlight(*(item.data(0, Role.UserRole) or (None, None)))

    def _pick(self, at):
        best = None
        stack = [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount())]
        while stack:
            it = stack.pop()
            a, b = it.data(0, Role.UserRole) or (None, None)
            if a is not None and a <= at < b and (best is None or b - a <= best[0]):
                best = (b - a, it)
            stack += [it.child(i) for i in range(it.childCount())]
        if best:
            self.tree.setCurrentItem(best[1])
            self.tree.scrollToItem(best[1])


class Row(QTreeWidgetItem):
    """Sorts by the raw value behind each cell."""

    def fill(self, cells):
        for i, (text, key) in enumerate(cells):
            if self.text(i) != text:
                self.setText(i, text)
            self.setData(i, Role.UserRole, key)

    def __lt__(self, other):
        c = self.treeWidget().sortColumn()
        a, b = self.data(c, Role.UserRole), other.data(c, Role.UserRole)
        return a < b if type(a) is type(b) else str(a) < str(b)


class Connections(QTreeWidget):
    """One row per pair of addresses, with that pair's sessions underneath."""
    HEAD = ["Local and remote address", "Host", "Country", "Network owner", "Process", "Sessions", "State", "Received", "Sent",
            "Packets", "Duration", "Last seen"]

    def __init__(self):
        super().__init__()
        self.setHeaderLabels(self.HEAD)
        self.setAlternatingRowColors(True)
        self.setUniformRowHeights(True)
        self.setSortingEnabled(True)
        self.sortByColumn(7, Qt.SortOrder.DescendingOrder)
        self.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for i, w in enumerate((300, 180, 100, 150, 130, 70, 80, 85, 85, 75, 80, 100)):
            self.header().resizeSection(i, w)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.pairs, self.items, self.epoch = {}, {}, None

    def refresh(self, rows, epoch):
        if epoch != self.epoch:
            self.clear()
            self.pairs, self.items, self.epoch = {}, {}, epoch
        self.setSortingEnabled(False)
        groups = {}
        for c in rows:
            groups.setdefault((c["local"], c["remote"]), []).append(c)
        live = {c["id"] for c in rows}
        for k in [k for k in self.items if k not in live]:
            it = self.items.pop(k)
            it.parent().removeChild(it)
        for k in [k for k in self.pairs if k not in groups]:
            self.takeTopLevelItem(self.indexOfTopLevelItem(self.pairs.pop(k)))
        for key, conns in groups.items():
            top = self.pairs.get(key)
            if top is None:
                top = self.pairs[key] = Row(self)
                top.setData(0, Role.UserRole + 1, "ip %s and ip %s" % key)
            tot = lambda k: sum(c[k] for c in conns)
            who = lambda cs: ", ".join(sorted({c["process"] for c in cs if c["process"]}))
            names = lambda k: ", ".join(sorted({c[k] for c in conns if c[k]}))
            first, last = min(c["first"] for c in conns), max(c["last"] for c in conns)
            top.fill(self._cells("%s  ↔  %s" % (BOOK.label(key[0]), BOOK.label(key[1])), key[1], names("host"), key[1], who(conns), len(conns), "",
                                 tot("in_b"), tot("out_b"), tot("in_p") + tot("out_p"), first, last))
            for c in conns:
                it = self.items.get(c["id"])
                if it is None:
                    it = self.items[c["id"]] = Row(top)
                    it.setData(0, Role.UserRole + 1, "conn %d" % c["id"])
                    it.setData(0, Role.UserRole + 2, c["id"])
                name = c["proto"] + (" (%s)" % c["app"] if c["app"] else "")
                if c["lport"] or c["rport"]:
                    name += ", port %d to %d" % (c["lport"], c["rport"])
                it.fill(self._cells(name, c["rport"], c["host"], "", "%s (%d)" % (c["process"], c["pid"]) if c["process"] else "", 1, c["state"].capitalize(), c["in_b"],
                                    c["out_b"], c["in_p"] + c["out_p"], c["first"], c["last"]))
        self.setSortingEnabled(True)

    @staticmethod
    def _cells(name, key, host, remote, process, n, state, got, sent, packets, first, last):
        g = GEO.find(remote)
        return [(name, key), (host, host), (g.country, g.country), (g.owner, g.owner), (process, process), (str(n), n), (state, state), (human(got), got),
                (human(sent), sent), (format(packets, ","), packets), ("%.1f s" % (last - first), last - first),
                (clock(last)[:8], last)]


class StreamWindow(QDialog):
    LIMIT = 400_000

    def __init__(self, parent, conn, chunks, cut, tls=None):
        """tls: None if nothing was decrypted, otherwise what went wrong, or an empty string."""
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.chunks = chunks
        self.setWindowTitle("%s stream, %s port %d" % (conn["proto"], conn["host"] or conn["remote"], conn["rport"]))
        self.resize(860, 620)
        sent = sum(len(b) for w, b, _ in chunks if w == "out")
        got = sum(len(b) for w, b, _ in chunks if w == "in")
        notes = ["Sent %s, received %s." % (human(sent), human(got))]
        if tls is not None:
            notes.append("%s, decrypted with your key file. %s" % (conn["app"], tls))
        elif conn["app"] in ("TLS", "QUIC", "SSH"):
            notes.append("This connection is encrypted with %s, so its contents can't be read." % conn["app"])
        if cut or sent + got > self.LIMIT:
            notes.append("Only the start is shown." + (" Saving includes up to 2 MB." if sent + got > self.LIMIT else ""))
        if not chunks:
            notes = ["No data was sent on this connection."]
        label = QLabel(" ".join(notes))
        label.setWordWrap(True)
        self.tabs = QTabWidget()
        self.views = []
        for title in ("Text", "Hex"):
            view = QPlainTextEdit(readOnly=True)
            view.setFont(mono())
            view.setAccessibleName("Stream as " + title.lower())
            self.views.append(view)
            self.tabs.addTab(view, title)
        self.which = QComboBox()
        for text, way in (("Both directions", ""), ("Sent only", "out"), ("Received only", "in")):
            self.which.addItem(text, way)
        self.which.setAccessibleName("Direction")
        self.which.currentIndexChanged.connect(self._fill)
        self.find = QLineEdit()
        self.find.setPlaceholderText("Find in stream, then press Return")
        self.find.setAccessibleName("Find in stream")
        self.find.returnPressed.connect(self._find)
        top = QHBoxLayout()
        top.addWidget(self.which)
        top.addWidget(self.find, 1)
        self._fill()
        row = QHBoxLayout()
        row.addStretch()
        for text, way in (("Save sent data…", "out"), ("Save received data…", "in")):
            b = QPushButton(text)
            b.setAutoDefault(False)
            b.setEnabled(any(w == way for w, _, _ in chunks))
            b.clicked.connect(lambda _=False, w=way: self._save(w))
            row.addWidget(b)
        box = QVBoxLayout(self)
        box.addWidget(label)
        box.addLayout(top)
        box.addWidget(self.tabs)
        box.addLayout(row)

    def _fill(self):
        only = self.which.currentData()
        for view, is_text in zip(self.views, (True, False)):
            view.clear()
            cur, left, at = view.textCursor(), self.LIMIT, {"in": 0, "out": 0}
            cur.beginEditBlock()
            for way, data, missing in self.chunks:
                if left <= 0:
                    break
                if only and way != only:
                    continue
                head, body = QTextCharFormat(), QTextCharFormat()
                head.setForeground(theme.WAYS[way])
                head.setFontWeight(QFont.Weight.Bold)
                note = ", after %s bytes that were not captured" % format(missing, ",") if missing else ""
                cur.insertText("%s %s%s\n" % ("Sent" if way == "out" else "Received", human(len(data)), note), head)
                piece = data[:left]
                left -= len(piece)
                cur.insertText((self._text(piece) if is_text else hexdump(piece, at[way])).rstrip("\n") + "\n\n", body)
                at[way] += len(data)
            cur.endEditBlock()
            view.moveCursor(QTextCursor.MoveOperation.Start)

    def changeEvent(self, e):
        super().changeEvent(e)
        if e.type() == QEvent.Type.PaletteChange and hasattr(self, "find"):
            self._fill()

    def _find(self):
        view, text = self.views[self.tabs.currentIndex()], self.find.text()
        if text and not view.find(text):  # Start again from the top once.
            view.moveCursor(QTextCursor.MoveOperation.Start)
            if not view.find(text):
                QToolTip.showText(self.find.mapToGlobal(self.find.rect().bottomLeft()), "No match", self.find)

    @staticmethod
    def _text(data):
        s = data.decode("utf-8", "replace").replace("\r\n", "\n")
        return "".join(c if c.isprintable() or c in "\n\t" else "." for c in s)

    def _save(self, way):
        path, _ = QFileDialog.getSaveFileName(self, "Save stream data", "stream.bin")
        if path:
            try:
                with open(path, "wb") as f:
                    f.write(b"".join(b for w, b, _ in self.chunks if w == way))
            except OSError as e:
                QMessageBox.warning(self, "Could not save", str(e))
