"""The Summary tab: what happened, in plain words, for this capture or for the last days."""
import datetime
import html
import sqlite3
import time

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QPainterPath
from PySide6.QtWidgets import QCheckBox, QComboBox, QHBoxLayout, QLabel, QPushButton, QToolTip, QTreeWidget, QVBoxLayout, QWidget

from . import history, insights, theme
from .charts import Chart
from .panels import RIGHT, ShareBar
from .summary import human, percent
from .views import Row

Role = Qt.ItemDataRole
PERIODS = (("This capture", 0), ("Today", 1), ("Last 7 days", 7), ("Last 30 days", 30))
WAYS = (("By program", "program", "site"), ("By website or service", "site", "program"), ("By country", "country", "site"))
MOST, MOST_CHILDREN = 200, 50


def short(day):
    d = datetime.date.fromisoformat(day)
    return d.strftime("%b ") + str(d.day)


class DailyBars(Chart):
    """One bar per day: received above the line, sent below it, on one scale."""

    def __init__(self):
        super().__init__()
        self.setFixedHeight(190)
        self.setAccessibleName("Data per day. The table below has the same totals.")

    def plot(self):
        return QRectF(74, 32, max(10, self.width() - 90), self.height() - 62)

    def mouseMoveEvent(self, e):
        r, n = self.plot(), len(self.data or ())
        i = int((e.position().x() - r.left()) / r.width() * n) if n else -1
        self.hover = i if 0 <= i < n else None
        if self.hover is not None:
            day, got, sent, seconds = self.data[i]
            QToolTip.showText(e.globalPosition().toPoint(), "%s\nReceived %s\nSent %s\n%s" % (
                short(day), human(got), human(sent), "Recorded for " + insights.duration(seconds) if seconds else "Nothing recorded"), self)
        self.update()

    def paintEvent(self, _):
        q = self.begin()
        text, soft, grid = self.inks()
        r, days = self.plot(), self.data or []
        up, down = max((d[1] for d in days), default=0), max((d[2] for d in days), default=0)
        if not up + down:
            q.setPen(soft)
            q.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Nothing recorded in these days.")
            return
        # Sent data is usually far less, so each side only gets the room it needs.
        zero = r.top() + r.height() * max(.15, min(.85, up / (up + down)))
        scale = min((zero - r.top()) / up if up else 1e9, (r.bottom() - zero) / down if down else 1e9)
        w = r.width() / len(days)
        bar = max(3.0, min(24.0, w * .6))
        if self.hover is not None and self.hover < len(days):
            q.fillRect(QRectF(r.left() + self.hover * w, r.top(), w, r.height()), grid)
        for i, (_, got, sent, _) in enumerate(days):
            x = r.left() + (i + .5) * w - bar / 2
            for n, sign, color in ((got, -1, theme.RECEIVED), (sent, 1, theme.SENT)):
                size = n * scale
                if size < .5:
                    continue
                a, b = zero + sign, zero + sign * max(size, 2)
                c = min(4.0, bar / 2, abs(b - a))
                path = QPainterPath(QPointF(x, a))  # Rounded at the end with the data, square at the line.
                path.lineTo(x, b - sign * c)
                path.quadTo(x, b, x + c, b)
                path.lineTo(x + bar - c, b)
                path.quadTo(x + bar, b, x + bar, b - sign * c)
                path.lineTo(x + bar, a)
                path.closeSubpath()
                q.fillPath(path, color)
        q.setPen(soft)
        q.drawLine(QPointF(r.left(), zero), QPointF(r.right(), zero))
        side = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        q.drawText(QRectF(0, zero - 9, r.left() - 8, 18), side, "0")
        if up * scale > 24:
            q.drawText(QRectF(0, zero - up * scale - 9, r.left() - 8, 18), side, human(up))
            q.setPen(grid)
            q.drawLine(QPointF(r.left(), zero - up * scale), QPointF(r.right(), zero - up * scale))
        q.setPen(soft)
        every = max(1, -(-len(days) // max(1, int(r.width() // 64))))
        for i, d in enumerate(days):
            if (len(days) - 1 - i) % every == 0:
                q.drawText(QRectF(r.left() + (i + .5) * w - 40, r.bottom() + 6, 80, 18), Qt.AlignmentFlag.AlignCenter, short(d[0]))
        x = r.left()
        for name, color in (("Received", theme.RECEIVED), ("Sent", theme.SENT)):
            q.setPen(Qt.PenStyle.NoPen)
            q.setBrush(color)
            q.drawRoundedRect(QRectF(x, 9, 10, 10), 2, 2)
            q.setPen(text)
            q.drawText(QPointF(x + 15, 18), name)
            x += 100


class SummaryView(QWidget):
    use_filter = Signal(str)
    changed = Signal()
    forget = Signal()
    ask_slow = Signal()

    def __init__(self, engine, store):
        super().__init__()
        self.engine, self.history, self.found = engine, store, []
        self.rows, self.shown, self.next, self.chosen, self.period = {}, None, 0, False, None
        self.when, self.by = QComboBox(), QComboBox()
        for text, days in PERIODS:
            self.when.addItem(text, days)
        for text, *_ in WAYS:
            self.by.addItem(text)
        self.when.setAccessibleName("Period")
        self.by.setAccessibleName("Group the table")
        self.when.activated.connect(self._choose)
        self.by.currentIndexChanged.connect(lambda _: self.refresh(True))
        self.keep = QCheckBox("Keep daily totals")
        self.keep.setChecked(store.settings["on"])
        self.keep.setToolTip("Saves how much data each program exchanged with each website per day, on this Mac only, for %d days.\n"
                             "Packets and their contents are not part of it. Captures of other computers are left out." % store.settings["days"])
        self.keep.toggled.connect(self._keep)
        erase = QPushButton("Delete history…")
        erase.clicked.connect(self.forget)
        bar = QHBoxLayout()
        for w in (self.when, self.by):
            bar.addWidget(w)
        why = QPushButton("Why is it slow?")
        why.setToolTip("Checks your Wi-Fi, router, internet connection and a website")
        why.clicked.connect(self.ask_slow)
        bar.addWidget(why)
        bar.addStretch()
        for w in (self.keep, erase):
            bar.addWidget(w)
        self.head, self.text = QLabel(), QLabel()
        font = self.head.font()
        font.setPointSizeF(font.pointSizeF() * 1.5)
        font.setBold(True)
        self.head.setFont(font)
        for label in (self.head, self.text):
            label.setWordWrap(True)
        self.head.setTextFormat(Qt.TextFormat.PlainText)
        self.text.setTextFormat(Qt.TextFormat.RichText)
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.LinksAccessibleByMouse | Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
        self.text.linkActivated.connect(self._follow)
        self.bars = DailyBars()
        self.table = QTreeWidget()
        self.table.setAccessibleName("Data by program, website or country")
        self.table.setAlternatingRowColors(True)
        self.table.setUniformRowHeights(True)
        self.table.setSortingEnabled(True)
        self.table.itemDoubleClicked.connect(lambda it, _: it.data(0, Role.UserRole + 1) and self.use_filter.emit(it.data(0, Role.UserRole + 1)))
        self.table.setHeaderLabels(["Program", "Received", "Sent", "Connections", "Share"])
        for i, w in enumerate((420, 110, 110, 110, 120)):
            self.table.header().resizeSection(i, w)
        self.table.setItemDelegateForColumn(4, ShareBar(self.table))
        self.table.sortByColumn(4, Qt.SortOrder.DescendingOrder)
        box = QVBoxLayout(self)
        box.setSpacing(10)
        box.addLayout(bar)
        for w in (self.head, self.text, self.bars):
            box.addWidget(w)
        box.addWidget(self.table, 1)

    def _choose(self):
        self.chosen = True
        self.refresh(True)

    def _keep(self, on):
        self.history.settings["on"] = on
        self.changed.emit()

    def refresh(self, now=False):
        """Called every second. Reads again less often, since a busy day is thousands of rows."""
        if not self.chosen:
            self.when.setCurrentIndex(0 if self.engine.packets or self.engine.source == "live" else 1)
        if not now and time.monotonic() < self.next:
            return
        begin, days = time.monotonic(), self.when.currentData()
        try:
            p = self.history.read(days, time.time()) if days else history.of_capture(self.engine)
        except (OSError, sqlite3.Error) as e:
            p = history.Period([], 0, [], None, None, [])
            self.history.problem = "The history could not be read. %s" % e
        self.next = time.monotonic() + max(10 if days else 2, 20 * (time.monotonic() - begin))
        self.period = p
        self.found = insights.findings(p, days == 1)
        self.bars.setVisible(days > 1)
        self.bars.set_data(p.days)
        if p.uses:
            self.head.setText(insights.headline(p, self.when.currentText()))
            note = "Based on %s of capture. Only traffic that Wavelength captured is counted." % insights.duration(p.seconds)
        else:
            self.head.setText("Nothing here yet")
            note = ("Start a capture, or open a file, and this page tells you what happened." if not days else
                    "Wavelength adds to these totals while it captures on this Mac." if self.history.settings["on"] else
                    "Turn on “Keep daily totals” to see more than the current capture here.")
        lines = "".join("<li style='margin-bottom:5px'>%s</li>" % (
            "<a style='color:%s; text-decoration:none' href='%d'>%s</a>" % (theme.LINK, i, html.escape(f.text)) if f.group else html.escape(f.text)) for i, f in enumerate(self.found))
        self.text.setText("<ul style='margin-left:-22px'>%s</ul>" % lines * bool(lines) + "<span style='color:%s'>%s</span>" % (theme.MUTED, html.escape(note)))
        self._fill(p.uses)

    def _fill(self, uses):
        title, group, inner = WAYS[self.by.currentIndex()]
        kind = self.when.currentData(), group, self.engine.epoch
        if kind != self.shown:
            self.table.clear()
            self.rows, self.shown = {}, kind
            self.table.headerItem().setText(0, title[3:].capitalize())
        self.table.setSortingEnabled(False)
        whole, parts, now = sum(u.got + u.sent for u in uses) or 1, {}, set()
        for u in uses:
            parts.setdefault(getattr(u, group), []).append(u)
        for key, got, sent, conns in insights.totals(uses, group)[:MOST]:
            now.add((key,))
            top = self._row((key,), self.table, group, key, got, sent, conns, whole)
            for k, *v in insights.totals(parts[key], inner)[:MOST_CHILDREN]:
                now.add((key, k))
                self._row((key, k), top, inner, k, *v, whole)
        for key in sorted((k for k in self.rows if k not in now), key=len, reverse=True):
            it = self.rows.pop(key)
            (it.parent() or self.table.invisibleRootItem()).removeChild(it)
        self.table.setSortingEnabled(True)

    def _row(self, key, parent, group, name, got, sent, conns, whole):
        it = self.rows.get(key)
        if it is None:
            it = self.rows[key] = Row(parent)
            it.setData(0, Role.UserRole + 1, insights.filter_for(group, name))
            for i in (1, 2, 3):
                it.setTextAlignment(i, RIGHT)
        text = insights.named(name) if group == "program" else name or "Unknown country"
        share = (got + sent) / whole
        it.fill([(text, text.lower()), (human(got), got), (human(sent), sent), (format(conns, ","), conns), (percent(share), float(share))])
        return it

    def _follow(self, link):
        f = self.found[int(link)] if link.isdigit() and int(link) < len(self.found) else None
        if f is None:
            return
        if not self.when.currentData() and f.filter:  # The packets are still here.
            return self.use_filter.emit(f.filter)
        self.by.setCurrentIndex(insights.GROUPS.index(f.group))
        it = self.rows.get((f.key,))
        if it:
            it.setExpanded(True)
            self.table.setCurrentItem(it)
            self.table.scrollToItem(it)
