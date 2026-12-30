"""The statistics tables, the Calls tab and the search bar."""
from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QMenu, QPushButton, QStyledItemDelegate,
                               QTreeWidget, QTreeWidgetItem, QWidget)

from . import theme
from .names import BOOK
from .summary import human, percent
from .views import Row, clock

Role = Qt.ItemDataRole
RIGHT = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter


class ShareBar(QStyledItemDelegate):
    """Draws a pale bar behind the percentage."""

    def paint(self, q, option, index):
        part = index.data(Role.UserRole)
        if isinstance(part, float) and part > 0:
            r = QRectF(option.rect).adjusted(2, 3, -2, -3)
            r.setWidth(max(1.0, r.width() * min(1.0, part)))
            q.fillRect(r, theme.BAR)
        super().paint(q, option, index)


class StatTable(QTreeWidget):
    """Shows one table from summary.py and keeps the selection while it updates."""
    use_filter = Signal(str)
    name_address = Signal(str)

    def __init__(self, name, widths, nameable=False):
        super().__init__()
        self.setAccessibleName(name)
        self.setRootIsDecorated(False)
        self.setAlternatingRowColors(True)
        self.setUniformRowHeights(True)
        self.setSortingEnabled(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._menu)
        self.itemDoubleClicked.connect(lambda it, _: self._use(it))
        self.widths, self.nameable, self.rows, self.epoch, self.heads = widths, nameable, {}, None, None

    def refresh(self, table, epoch):
        if self.heads is None:
            shares = any(r.share is not None for r in table.rows)
            self.heads = table.heads + (["Share"] if shares or not table.rows else [])
            self.setHeaderLabels(self.heads)
            for i, w in enumerate(self.widths):
                self.header().resizeSection(i, w)
            self.setItemDelegateForColumn(len(table.heads), ShareBar(self))
            self.header().setStretchLastSection(True)
            # Packet sizes read best in order of size, everything else by amount.
            self.sortByColumn(0 if table.title == "Packet sizes" else len(self.heads) - 1,
                              Qt.SortOrder.AscendingOrder if table.title == "Packet sizes" else Qt.SortOrder.DescendingOrder)
        if epoch != self.epoch:
            self.clear()
            self.rows, self.epoch = {}, epoch
        self.setSortingEnabled(False)
        now = {r.key: r for r in table.rows}
        for key in [k for k in self.rows if k not in now]:
            self.takeTopLevelItem(self.indexOfTopLevelItem(self.rows.pop(key)))
        for key, r in now.items():
            it = self.rows.get(key)
            if it is None:
                it = self.rows[key] = Row(self)
                it.setData(0, Role.UserRole + 1, r.filter)
                it.setData(0, Role.UserRole + 2, str(key))
            it.fill(r.cells + ([(percent(r.share), float(r.share))] if r.share is not None else []))
            for i, (_, sort) in enumerate(r.cells):
                if not isinstance(sort, str):
                    it.setTextAlignment(i, RIGHT)
        self.setSortingEnabled(True)

    def _use(self, it):
        if it.data(0, Role.UserRole + 1):
            self.use_filter.emit(it.data(0, Role.UserRole + 1))

    def _menu(self, pos):
        it = self.itemAt(pos)
        if not it:
            return
        m, col = QMenu(self), self.columnAt(pos.x())
        m.addAction("Show packets", lambda: self._use(it)).setEnabled(bool(it.data(0, Role.UserRole + 1)))
        if self.nameable:
            key = it.data(0, Role.UserRole + 2)
            m.addAction("Name %s…" % key, lambda: self.name_address.emit(key))
        m.addAction("Copy “%s”" % it.text(col)[:40], lambda: QGuiApplication.clipboard().setText(it.text(col)))
        m.exec(self.viewport().mapToGlobal(pos))


def grade(score):
    return "" if score is None else "%.1f %s" % (score, "good" if score >= 4 else "fair" if score >= 3.6 else "poor")


class Calls(QTreeWidget):
    """SIP calls, with their audio streams underneath."""
    HEAD = ["From, or stream", "To", "State", "Started", "Duration", "Codec", "Packets", "Lost", "Late",
            "Average jitter", "Highest jitter", "Quality"]
    use_filter = Signal(str)
    menu_for = Signal(int, object)

    def __init__(self):
        super().__init__()
        self.setHeaderLabels(self.HEAD)
        self.setAlternatingRowColors(True)
        self.setAccessibleName("Calls")
        self.setToolTip("Loss and jitter are measured at this Mac. For sent audio, they describe it as it leaves,\n"
                        "not as the other side hears it. Quality is an estimate from 1 to 4.4, based on codec, loss and jitter.")
        for i, w in enumerate((200, 290, 70, 65, 65, 60, 60, 80, 40, 95, 95, 80)):
            self.header().resizeSection(i, w)
        self.itemDoubleClicked.connect(lambda it, _: self.use_filter.emit(it.data(0, Role.UserRole)))
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(lambda pos: self.itemAt(pos) and self.menu_for.emit(
            self.call_of(self.itemAt(pos)), self.viewport().mapToGlobal(pos)))
        self.rows, self.epoch = {}, None

    @staticmethod
    def call_of(it):
        """The number of the call that a row belongs to, or 0."""
        return int((it.parent() or it).data(0, Role.UserRole).split()[1]) if it else 0

    def refresh(self, calls, epoch):
        if epoch != self.epoch:
            self.clear()
            self.rows, self.epoch = {}, epoch
        now = {c["id"] for c in calls}
        for k in [k for k in self.rows if k not in now]:
            self.takeTopLevelItem(self.indexOfTopLevelItem(self.rows.pop(k)))
        for c in calls:
            top = self.rows.get(c["id"])
            if top is None:
                top = self.rows[c["id"]] = QTreeWidgetItem()
                self.insertTopLevelItem(0, top)
                top.setData(0, Role.UserRole, "call %d" % c["id"])
                top.setExpanded(True)
            self._put(top, [c["from"], c["to"], c["state"], clock(c["start"])[:8],
                            "%.1f s" % c["duration"] if c["duration"] else "",
                            ", ".join(sorted({s["codec"] for s in c["streams"] if s["codec"]}))])
            for i, s in enumerate(c["streams"]):
                it = top.child(i) or QTreeWidgetItem(top)
                it.setData(0, Role.UserRole, "call %d and src %s and sport %d and rtp" % (c["id"], s["src"], s["sport"]))
                self._put(it, ["%s, %s" % ({"in": "Received", "out": "Sent"}.get(s["dir"], "Passing"), human(s["bytes"])),
                               "%s port %d to %s port %d" % (BOOK.label(s["src"]), s["sport"], BOOK.label(s["dst"]), s["dport"]),
                               "", clock(s["first"])[:8], "%.1f s" % (s["last"] - s["first"]), s["codec"],
                               format(s["packets"], ","), "%d (%.1f%%)" % (s["lost"], s["loss"] * 100), str(s["late"]),
                               "%.1f ms" % s["jitter"], "%.1f ms" % s["jitter_max"], grade(s["quality"])])

    @staticmethod
    def _put(it, texts):
        for i, text in enumerate(texts):
            if it.text(i) != text:
                it.setText(i, text)
            if i >= 6:
                it.setTextAlignment(i, RIGHT)


class FindBar(QWidget):
    """Steps through the packets that contain a text or some bytes."""
    step = Signal(int)
    show_all = Signal()
    closed = Signal()

    def __init__(self):
        super().__init__()
        self.kind = QComboBox()
        self.kind.addItem("Text", "text")
        self.kind.addItem("Hex", "hex")
        self.kind.setAccessibleName("Search for")
        self.kind.currentIndexChanged.connect(self._hint)
        self.field = QLineEdit()
        self.field.setAccessibleName("Find in packets")
        self.field.setClearButtonEnabled(True)
        self.field.returnPressed.connect(lambda: self.step.emit(1))
        self.note = QLabel()
        row = QHBoxLayout(self)
        row.setContentsMargins(8, 6, 8, 6)
        row.addWidget(QLabel("Find"))
        row.addWidget(self.kind)
        row.addWidget(self.field, 1)
        row.addWidget(self.note)
        for text, fn in (("Previous", lambda: self.step.emit(-1)), ("Next", lambda: self.step.emit(1)),
                         ("Show all matches", self.show_all.emit), ("Close", self.closed.emit)):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            row.addWidget(b)
        self._hint()

    def _hint(self):
        self.field.setPlaceholderText("Text in the packet or its Info column" if self.kind.currentData() == "text"
                                      else "Bytes, for example: 16 03 01")

    def needle(self):
        """(lowercase text or None, bytes). Raises ValueError for bad hex."""
        text = self.field.text()
        if self.kind.currentData() == "text":
            return text.lower(), text.lower().encode()
        return None, bytes.fromhex(text.replace(":", " ").replace("0x", " "))
