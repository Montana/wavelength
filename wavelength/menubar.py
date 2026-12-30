"""The menu bar icon, and keeping macOS from slowing the capture down while no window is open."""
import ctypes
import sqlite3
import sys
import time

from PySide6.QtCore import QObject, QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from .summary import human


# The upper arrow of the logo, on a 400 by 400 grid. The lower one is the same, turned around.
ARROW = ((149, 97), (262, 97), (282, 130), (282, 116), (327, 164), (279, 210), (279, 192), (232, 192), (219, 169), (181, 169), (177, 176), (100, 176))


def picture(on):
    """The logo's two arrows, solid while capturing and faint otherwise. macOS picks the color, since it is a mask."""
    icon = QIcon()
    for scale in (1, 2, 3):
        pix = QPixmap(18 * scale, 18 * scale)
        pix.fill(Qt.GlobalColor.transparent)
        p = QPainter(pix)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.translate(9 * scale, 9 * scale)
        p.scale(scale / 15.5, scale / 15.5)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(0, 0, 0, 255 if on else 105))
        for way in (1, -1):
            p.drawPolygon([QPointF((x - 200) * way, (y - 200) * way) for x, y in ARROW])
        p.end()
        pix.setDevicePixelRatio(scale)
        icon.addPixmap(pix)
    icon.setIsMask(True)
    return icon


class Awake:
    """Tells macOS that work is going on, so it doesn't slow down an app without a window. The Mac may still sleep."""
    ALLOW_SLEEP = 0x00FFFFFF & ~(1 << 20)  # NSActivityUserInitiatedAllowingIdleSystemSleep

    def __init__(self):
        self.token = None

    @staticmethod
    def _send(target, name, *args, kinds=()):
        objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        objc.sel_registerName.restype, objc.sel_registerName.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
        objc.objc_getClass.restype, objc.objc_getClass.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
        if isinstance(target, bytes):
            target = objc.objc_getClass(target)
        call = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, *kinds)(("objc_msgSend", objc))
        return call(target, objc.sel_registerName(name), *args)

    def set(self, on):
        if on == bool(self.token) or sys.platform != "darwin":
            return
        ctypes.CDLL("/System/Library/Frameworks/Foundation.framework/Foundation")
        info = self._send(b"NSProcessInfo", b"processInfo")
        if on:
            why = self._send(b"NSString", b"stringWithUTF8String:", b"Capturing packets", kinds=(ctypes.c_char_p,))
            token = self._send(info, b"beginActivityWithOptions:reason:", self.ALLOW_SLEEP, why, kinds=(ctypes.c_uint64, ctypes.c_void_p))
            self.token = token and self._send(token, b"retain")
        else:
            self._send(info, b"endActivity:", self.token, kinds=(ctypes.c_void_p,))
            self._send(self.token, b"release")
            self.token = None


class MenuBar(QObject):
    def __init__(self, window, wanted):
        super().__init__(window)
        self.w, self.wanted, self.open, self.capturing = window, wanted, False, None
        self.menu = QMenu()
        self.state, self.today = self.menu.addAction(""), self.menu.addAction("")
        self.state.setEnabled(False)
        self.today.setEnabled(False)
        self.menu.addSeparator()
        self.toggle = self.menu.addAction("Start capture", window.toggle)
        self.menu.addAction("Open Wavelength", window.reveal)
        self.menu.addSeparator()
        self.menu.addAction("Quit Wavelength", window.quit)
        self.menu.aboutToShow.connect(self.opened)
        self.menu.aboutToHide.connect(lambda: setattr(self, "open", False))
        self.icon = QSystemTrayIcon(self)
        self.icon.setContextMenu(self.menu)
        self.show_state()
        self.set(wanted)

    @property
    def on(self):
        return self.wanted and QSystemTrayIcon.isSystemTrayAvailable()

    def set(self, wanted):
        self.wanted = wanted
        self.icon.setVisible(self.on)

    def opened(self):
        self.open = True
        self.today.setText(self.used_today())
        self.today.setVisible(bool(self.today.text()))
        self.show_state()

    def used_today(self):
        """What the daily totals say, or nothing if they are off."""
        if not self.w.history.settings["on"]:
            return ""
        try:
            uses = self.w.history.read(1, time.time()).uses
        except (OSError, sqlite3.Error):
            return ""
        if not uses:
            return "Nothing captured today"
        return "Today: %s received, %s sent" % (human(sum(u.got for u in uses)), human(sum(u.sent for u in uses)))

    def show_state(self):
        """Called four times a second, so it only touches what changed."""
        c = self.w.capture
        if c.running != self.capturing:
            self.capturing = c.running
            self.icon.setIcon(picture(c.running))
            self.icon.setToolTip("Wavelength is capturing" if c.running else "Wavelength is not capturing")
            self.toggle.setText("Stop capture" if c.running else "Start capture")
        if self.open:
            s = self.w.engine.stats.last_second()
            self.state.setText("%s/s received, %s/s sent" % (human(s[0]), human(s[1])) if c.running else "Not capturing")
