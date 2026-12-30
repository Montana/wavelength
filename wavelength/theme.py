"""Colors for the whole app, for light and dark windows. Use them as theme.NAME, since they change with the mode."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette

MODES = (("Same as macOS", "auto"), ("Light", "light"), ("Dark", "dark"))
LIGHT = {"received": "#0a32d2", "sent": "#8a1289", "ways": ("#0a32d2", "#8a1289", "#3c3c3c"),
         # Bytes and tree headings share a color per layer: link, network, transport, then contents.
         "layers": ("#d40f0f", "#0a32d2", "#c410b8", "#202020"),
         "slices": ("#0f6fd1", "#d9971a", "#8a3fa6", "#1f9e86", "#d94fc4", "#5b8a14", "#4b55d6"), "other": "#8a8a8a", "tint": .2,
         "bar": "#cfe2f6", "link": "#0a4fa3", "muted": "#5c5c5c", "error": "#b00c0c", "window": "#f0f0f0", "base": "#ffffff", "alt": "#f7f7f9",
         "text": "#202020", "line": "#d4d4d4", "soft": "#e2e2e2", "hint": "#6e6e6e", "off": "#8c8c8c", "button": "#f0f0f0", "select": "#0078d7"}
DARK = {"received": "#5b8cff", "sent": "#d45fd0", "ways": ("#7aa5ff", "#e58be2", "#c8c8c8"),
        "layers": ("#ff7b72", "#7aa5ff", "#f08ae6", "#e8e8e8"),
        "slices": ("#3f8fe8", "#c98a1c", "#a865c4", "#22a088", "#d858c4", "#6f9f2a", "#6d78ee"), "other": "#8a8a8a", "tint": .3,
        "bar": "#27466b", "link": "#7db4ff", "muted": "#a8a8a8", "error": "#ff8a80", "window": "#2b2b2b", "base": "#1e1e1e", "alt": "#262628",
        "text": "#e8e8e8", "line": "#454545", "soft": "#3a3a3a", "hint": "#a0a0a0", "off": "#7c7c7c", "button": "#3a3a3a", "select": "#0a64b4"}
# Which protocols share a color, in the same order as SLICES. Used by the table and the pie.
GROUPS = [("TLS", {"TLS"}), ("QUIC", {"QUIC"}), ("Other TCP", {"TCP"}),
          ("DNS", {"DNS", "mDNS", "LLMNR"}), ("Other UDP", {"UDP"}), ("HTTP", {"HTTP"}),
          ("ICMP", {"ICMP", "ICMPv6"})]

STYLE = """
QMainWindow, QToolBar, QStatusBar, QDialog { background: %(window)s; }
QToolBar { border: 0; border-bottom: 1px solid %(line)s; spacing: 8px; padding: 6px; }
QStatusBar { border-top: 1px solid %(line)s; }
QHeaderView::section { background: %(base)s; color: %(text)s; border: 0; border-right: 1px solid %(soft)s;
                       border-bottom: 1px solid %(line)s; padding: 4px 6px; }
QTableView, QTreeView, QPlainTextEdit { border: 1px solid %(line)s; }
QTableView::item:selected, QTreeView::item:selected { background: %(select)s; color: #ffffff; }
QTableView::item { padding: 0 6px; }
QSplitter::handle { background: %(window)s; }
QPushButton#start { background: #2f6db5; color: #ffffff; border: 0; border-radius: 5px; padding: 5px 14px; }
QPushButton#start:hover { background: #28609f; }
QPushButton#start:focus { border: 2px solid %(focus)s; padding: 3px 12px; }
QLineEdit[bad="true"] { border: 2px solid %(error)s; border-radius: 4px; padding: 2px; }
QLabel#error { color: %(error)s; }
"""


def layer_color(name):
    if name in ("Ethernet", "VLAN", "Loopback", "ARP") or name.startswith("Linux cooked"):
        return LAYERS[0]
    if name.startswith(("IPv4", "IPv6")):
        return LAYERS[1]
    if name in ("TCP", "UDP", "SCTP", "ICMP") or name.startswith("ICMPv6"):
        return LAYERS[2]
    return LAYERS[3]


def _set(c):
    """Fill in the module's colors from LIGHT or DARK."""
    global RECEIVED, SENT, WAYS, LAYERS, SLICES, OTHER, TINTS, OTHER_TINT, BAR, LINK, MUTED, ERROR
    RECEIVED, SENT, OTHER, BAR = (QColor(c[k]) for k in ("received", "sent", "other", "bar"))
    WAYS = dict(zip(("in", "out", "pass"), map(QColor, c["ways"])))
    LAYERS, SLICES, LINK, MUTED, ERROR = [QColor(x) for x in c["layers"]], c["slices"], c["link"], c["muted"], c["error"]

    def tint(color):
        """Close to the background, so text on it stays readable."""
        a, b = QColor(color), QColor(c["base"])
        return QColor(*(round(y + (x - y) * c["tint"]) for x, y in zip(a.getRgb()[:3], b.getRgb()[:3])))

    TINTS, OTHER_TINT = {name: tint(color) for (_, names), color in zip(GROUPS, SLICES) for name in names}, tint(OTHER)


_set(LIGHT)


def apply(app, mode="light"):
    """mode: a value of MODES."""
    hints = app.styleHints()
    if not app.property("wavelengthTheme"):  # Follows macOS when it changes, for example in the evening.
        hints.colorSchemeChanged.connect(lambda _: app.property("wavelengthTheme") == "auto" and _paint(app, "auto"))
    app.setProperty("wavelengthTheme", mode)
    S = Qt.ColorScheme
    hints.setColorScheme({"light": S.Light, "dark": S.Dark}.get(mode, S.Unknown))
    _paint(app, mode)


def _paint(app, mode):
    c = DARK if mode == "dark" or mode == "auto" and app.styleHints().colorScheme() == Qt.ColorScheme.Dark else LIGHT
    _set(c)
    if app.property("wavelengthColors") == c["base"]:
        return  # Styling every widget again is slow.
    app.setProperty("wavelengthColors", c["base"])
    p, R = QPalette(), QPalette.ColorRole
    for role, key in ((R.Window, "window"), (R.WindowText, "text"), (R.Base, "base"), (R.AlternateBase, "alt"), (R.Text, "text"),
                      (R.Button, "button"), (R.ButtonText, "text"), (R.Highlight, "select"), (R.ToolTipBase, "base"),
                      (R.ToolTipText, "text"), (R.PlaceholderText, "hint"), (R.Link, "link")):
        p.setColor(role, QColor(c[key]))
    p.setColor(R.HighlightedText, QColor("#ffffff"))
    for role in (R.Text, R.WindowText, R.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["off"]))
    app.setPalette(p)
    app.setStyleSheet(STYLE % {**c, "focus": "#12325a" if c is LIGHT else "#a9ccf5"})
