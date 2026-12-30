"""Bandwidth graph and protocol pie, drawn with QPainter."""
import time

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPainterPath, QPalette, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from . import theme
from .summary import human


def rate(n):
    return human(n) + "/s"


class Chart(QWidget):
    def __init__(self):
        super().__init__()
        self.setMouseTracking(True)
        self.data, self.hover = None, None

    def set_data(self, data):
        self.data = data
        self.update()

    def leaveEvent(self, _):
        self.hover = None
        self.update()

    def inks(self):
        text = self.palette().color(QPalette.ColorRole.Text)
        soft, grid = QColor(text), QColor(text)
        soft.setAlphaF(0.65)
        grid.setAlphaF(0.12)
        return text, soft, grid

    def begin(self):
        q = QPainter(self)
        q.setRenderHint(QPainter.RenderHint.Antialiasing)
        q.fillRect(self.rect(), self.palette().color(QPalette.ColorRole.Base))
        return q


class Bandwidth(Chart):
    """Received traffic above the line, sent traffic below it, on one scale."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(220)
        self.setAccessibleName("Bandwidth over time")

    def plot(self):
        return QRectF(84, 34, max(10, self.width() - 100), max(10, self.height() - 64))

    def mouseMoveEvent(self, e):
        r = self.plot()
        n = len(self.data[2]) if self.data else 0
        i = int((e.position().x() - r.left()) / r.width() * n)
        self.hover = i if 0 <= i < n else None
        if self.hover is not None:
            b = self.data[2][i]
            QToolTip.showText(e.globalPosition().toPoint(), "%s\nReceived %s\nSent %s\n%.0f packets/s" % (
                time.strftime("%H:%M:%S", time.localtime(self.data[0] + i * self.data[1])),
                rate(b[0]), rate(b[1]), b[3]), self)
        self.update()

    def paintEvent(self, _):
        q = self.begin()
        text, soft, grid = self.inks()
        r = self.plot()
        if not self.data:
            q.setPen(soft)
            q.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Start a capture or open a file to see bandwidth.")
            return
        t0, step, bins = self.data
        top = max(max(b[0], b[1]) for b in bins) or 1
        mag = 10 ** (len(str(int(top))) - 1)
        top = next(m * mag for m in (1, 2, 5, 10) if m * mag >= top)
        mid, half = r.center().y(), r.height() / 2
        for f in (-1, -0.5, 0, 0.5, 1):
            y = mid - f * half
            q.setPen(QPen(grid if f else soft, 1))
            q.drawLine(QPointF(r.left(), y), QPointF(r.right(), y))
            q.setPen(soft)
            q.drawText(QRectF(0, y - 9, r.left() - 8, 18), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                       rate(abs(f) * top) if f else "0")
        w = r.width() / len(bins)
        for k, sign, color in ((0, -1, theme.RECEIVED), (1, 1, theme.SENT)):
            pts = [QPointF(r.left() + (i + .5) * w, mid + sign * b[k] / top * half) for i, b in enumerate(bins)]
            line = QPainterPath(pts[0])
            for p in pts[1:]:
                line.lineTo(p)
            area = QPainterPath(line)
            area.lineTo(pts[-1].x(), mid)
            area.lineTo(pts[0].x(), mid)
            fill = QColor(color)
            fill.setAlphaF(0.18)
            q.fillPath(area, fill)
            q.setPen(QPen(color, 2))
            q.drawPath(line)
        x = r.left()
        for name, color in (("Received", theme.RECEIVED), ("Sent", theme.SENT)):
            q.setPen(Qt.PenStyle.NoPen)
            q.setBrush(color)
            q.drawRoundedRect(QRectF(x, 13, 10, 10), 2, 2)
            q.setPen(text)
            q.drawText(QPointF(x + 15, 22), name)
            x += 100
        q.setPen(soft)
        clock = lambda t: time.strftime("%H:%M:%S", time.localtime(t))
        foot = QRectF(r.left(), r.bottom() + 6, r.width(), 18)
        q.drawText(foot, Qt.AlignmentFlag.AlignLeft, clock(t0))
        q.drawText(foot, Qt.AlignmentFlag.AlignRight, clock(t0 + step * len(bins)))
        if self.hover is not None and self.hover < len(bins):
            x = r.left() + (self.hover + .5) * w
            q.drawLine(QPointF(x, r.top()), QPointF(x, r.bottom()))


class ProtocolPie(Chart):
    """Share of bytes by protocol, with a legend that gives every figure as text."""

    def __init__(self):
        super().__init__()
        self.setMinimumSize(420, 230)
        self.setAccessibleName("Protocol share")

    def slices(self):
        left = {name: (n, size) for name, n, size in self.data or []}
        out = []
        for (label, names), color in zip(theme.GROUPS, theme.SLICES):
            got = [left.pop(n) for n in names if n in left]
            if got:
                out.append((label, sum(g[0] for g in got), sum(g[1] for g in got), QColor(color)))
        if left:
            out.append(("Everything else", sum(v[0] for v in left.values()),
                        sum(v[1] for v in left.values()), QColor(theme.OTHER)))
        return out

    def paintEvent(self, _):
        q = self.begin()
        text, soft, _ = self.inks()
        parts = self.slices()
        total = sum(p[2] for p in parts)
        if not total:
            q.setPen(soft)
            q.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No packets yet.")
            return
        size = min(self.height() - 32, self.width() - 250, 280)
        box = QRectF(16, (self.height() - size) / 2, size, size)
        at = 90 * 16
        q.setPen(QPen(self.palette().color(QPalette.ColorRole.Base), 2 if len(parts) > 1 else 0))
        for _, _, n, color in parts:
            span = -n / total * 360 * 16
            q.setBrush(color)
            q.drawPie(box, round(at), round(at + span) - round(at))
            at += span
        x, y = box.right() + 24, self.height() / 2 - len(parts) * 12
        for label, count, n, color in parts:
            q.setPen(Qt.PenStyle.NoPen)
            q.setBrush(color)
            q.drawRoundedRect(QRectF(x, y + 7, 10, 10), 2, 2)
            q.setPen(text)
            q.drawText(QRectF(x + 18, y, 110, 24), Qt.AlignmentFlag.AlignVCenter, label)
            share = n / total * 100
            q.drawText(QRectF(x + 120, y, 52, 24), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                       "<0.1%" if share < .1 else "%.1f%%" % share)
            q.setPen(soft)
            q.drawText(QRectF(x + 184, y, 200, 24), Qt.AlignmentFlag.AlignVCenter,
                       "%s, %s packets" % (human(n), format(count, ",")))
            y += 24
