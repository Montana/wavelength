"""Colors for the whole app. The window is always light, so these are tuned for white."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette

RECEIVED = QColor("#0a32d2")
SENT = QColor("#8a1289")
PASSING = QColor("#3c3c3c")
WAYS = {"in": RECEIVED, "out": SENT, "pass": PASSING}
# Bytes and tree headings share a color per layer: link, network, transport, then contents.
LAYERS = [QColor("#d40f0f"), QColor("#0a32d2"), QColor("#c410b8"), QColor("#202020")]
SLICES = ["#0f6fd1", "#d9971a", "#8a3fa6", "#1f9e86", "#d94fc4", "#5b8a14", "#4b55d6"]
OTHER = "#8a8a8a"
# Which protocols share a color, in the same order as SLICES. Used by the table and the pie.
GROUPS = [("TLS", {"TLS"}), ("QUIC", {"QUIC"}), ("Other TCP", {"TCP"}),
          ("DNS", {"DNS", "mDNS", "LLMNR"}), ("Other UDP", {"UDP"}), ("HTTP", {"HTTP"}),
          ("ICMP", {"ICMP", "ICMPv6"})]


def _tint(color):
    """A pale version for cell backgrounds, so dark text on it stays readable."""
    c = QColor(color)
    return QColor(*(round(255 - (255 - v) * 0.2) for v in (c.red(), c.green(), c.blue())))


TINTS = {name: _tint(color) for (_, names), color in zip(GROUPS, SLICES) for name in names}
OTHER_TINT = _tint(OTHER)

STYLE = """
QMainWindow, QToolBar, QStatusBar, QDialog { background: #f0f0f0; }
QToolBar { border: 0; border-bottom: 1px solid #d4d4d4; spacing: 8px; padding: 6px; }
QStatusBar { border-top: 1px solid #d4d4d4; }
QHeaderView::section { background: #ffffff; color: #202020; border: 0; border-right: 1px solid #e2e2e2;
                       border-bottom: 1px solid #d4d4d4; padding: 4px 6px; }
QTableView, QTreeView, QPlainTextEdit { border: 1px solid #d4d4d4; }
QTableView::item:selected, QTreeView::item:selected { background: #0078d7; color: #ffffff; }
QTableView::item { padding: 0 6px; }
QSplitter::handle { background: #f0f0f0; }
QPushButton#start { background: #2f6db5; color: #ffffff; border: 0; border-radius: 5px; padding: 5px 14px; }
QPushButton#start:hover { background: #28609f; }
QPushButton#start:focus { border: 2px solid #12325a; padding: 3px 12px; }
QLineEdit[bad="true"] { border: 2px solid #d40f0f; border-radius: 4px; padding: 2px; }
"""


def layer_color(name):
    if name in ("Ethernet", "VLAN", "Loopback", "ARP") or name.startswith("Linux cooked"):
        return LAYERS[0]
    if name.startswith(("IPv4", "IPv6")):
        return LAYERS[1]
    if name in ("TCP", "UDP", "SCTP", "ICMP") or name.startswith("ICMPv6"):
        return LAYERS[2]
    return LAYERS[3]


def apply(app):
    app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    p, R = QPalette(), QPalette.ColorRole
    for role, color in ((R.Window, "#f0f0f0"), (R.WindowText, "#202020"), (R.Base, "#ffffff"),
                        (R.AlternateBase, "#f7f7f9"), (R.Text, "#202020"), (R.Button, "#f0f0f0"),
                        (R.ButtonText, "#202020"), (R.Highlight, "#0078d7"), (R.HighlightedText, "#ffffff"),
                        (R.ToolTipBase, "#ffffff"), (R.ToolTipText, "#202020"), (R.PlaceholderText, "#6e6e6e")):
        p.setColor(role, QColor(color))
    for role in (R.Text, R.WindowText, R.ButtonText):
        p.setColor(QPalette.ColorGroup.Disabled, role, QColor("#8c8c8c"))
    app.setPalette(p)
    app.setStyleSheet(STYLE)
