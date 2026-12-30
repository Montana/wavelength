"""Dialogs for disk logging and address names."""
import shlex

from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QPlainTextEdit, QPushButton, QSpinBox, QTableWidget,
                               QTableWidgetItem, QVBoxLayout)

from .capture import CaptureError, remote_command
from .disklog import LogError, clean
from .report import clean_auto

Standard = QDialogButtonBox.StandardButton


def _error():
    label = QLabel()
    label.setWordWrap(True)
    label.setStyleSheet("color: #b00c0c;")
    return label


class LogDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent)
        self.setWindowTitle("Log to disk")
        self.setMinimumWidth(540)
        self.on = QCheckBox("Write every live capture to disk")
        self.on.setChecked(settings["on"])
        self.folder = QLineEdit(settings["folder"])
        pick = QPushButton("Choose…")
        pick.clicked.connect(self._pick)
        row = QHBoxLayout()
        row.addWidget(self.folder, 1)
        row.addWidget(pick)
        spin = lambda low, top, value, tail: QSpinBox(minimum=low, maximum=top, value=value, suffix=tail, groupSeparatorShown=True)
        self.file_mb = spin(1, 100_000, settings["file_mb"], " MB")
        self.total_mb = spin(2, 10_000_000, settings["total_mb"], " MB")
        self.days = spin(0, 3650, settings["days"], " days")
        self.days.setSpecialValueText("No age limit")
        note = QLabel("The oldest log files are deleted when a limit is reached. Wavelength only deletes files that it named itself. "
                      "Log files hold the full contents of your traffic, and only your account can read them.")
        note.setWordWrap(True)
        self.error = _error()
        buttons = QDialogButtonBox(Standard.Save | Standard.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for label, w in (("", self.on), ("Folder", row), ("Start a new file at", self.file_mb),
                         ("Keep at most", self.total_mb), ("Delete after", self.days), ("", note), ("", self.error)):
            form.addRow(label, w)
        form.addRow(buttons)
        self.result_settings = settings

    def _pick(self):
        path = QFileDialog.getExistingDirectory(self, "Choose a folder", self.folder.text())
        if path:
            self.folder.setText(path)

    def accept(self):
        try:
            self.result_settings = clean({"on": self.on.isChecked(), "folder": self.folder.text(), "days": self.days.value(),
                                          "file_mb": self.file_mb.value(), "total_mb": self.total_mb.value()})
        except LogError as e:
            return self.error.setText(str(e))
        super().accept()


class ReportDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent)
        self.setWindowTitle("Scheduled reports")
        self.setMinimumWidth(540)
        self.on = QCheckBox("Save reports during live captures")
        self.on.setChecked(settings["on"])
        self.folder = QLineEdit(settings["folder"])
        pick = QPushButton("Choose…")
        pick.clicked.connect(lambda: LogDialog._pick(self))
        row = QHBoxLayout()
        row.addWidget(self.folder, 1)
        row.addWidget(pick)
        self.minutes = QSpinBox(minimum=1, maximum=10080, value=settings["minutes"], suffix=" minutes")
        self.keep = QSpinBox(minimum=1, maximum=10000, value=settings["keep"], suffix=" reports")
        self.kind = QComboBox()
        self.kind.addItem("Web page", "html")
        self.kind.addItem("CSV", "csv")
        self.kind.setCurrentIndex(self.kind.findData(settings["kind"]))
        note = QLabel("One more report is saved when the capture stops. Each one covers the capture from its start.")
        note.setWordWrap(True)
        self.error = _error()
        buttons = QDialogButtonBox(Standard.Save | Standard.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for label, w in (("", self.on), ("Every", self.minutes), ("Format", self.kind), ("Folder", row),
                         ("Keep the newest", self.keep), ("", note), ("", self.error)):
            form.addRow(label, w)
        form.addRow(buttons)
        self.result_settings = settings

    def accept(self):
        try:
            self.result_settings = clean_auto({"on": self.on.isChecked(), "minutes": self.minutes.value(), "keep": self.keep.value(),
                                               "kind": self.kind.currentData(), "folder": self.folder.text()})
        except ValueError as e:
            return self.error.setText(str(e))
        super().accept()


class KeysDialog(QDialog):
    def __init__(self, parent, path, suggested):
        super().__init__(parent)
        self.setWindowTitle("Read your own HTTPS traffic")
        self.setMinimumWidth(600)
        self.path = QLineEdit(path)
        self.path.setPlaceholderText("No key file, so HTTPS stays unreadable")
        pick = QPushButton("Choose…")
        pick.clicked.connect(self._pick)
        row = QHBoxLayout()
        row.addWidget(self.path, 1)
        row.addWidget(pick)
        note = QLabel("Chrome, Edge and Firefox can save the keys of their own connections to a file. Quit the browser first, then start "
                      "it from Terminal with one of these commands. Connections that it opens during a capture can then be read with "
                      "Follow stream and View > Web contents. Safari can't do this, and QUIC connections stay unreadable.")
        note.setWordWrap(True)
        self.commands = QPlainTextEdit(readOnly=True)
        file = path or suggested
        self.commands.setPlainText("\n".join((
            "open -a 'Google Chrome' --args --disable-quic --ssl-key-log-file=%s" % shlex.quote(file),
            "SSLKEYLOGFILE=%s /Applications/Firefox.app/Contents/MacOS/firefox" % shlex.quote(file))))
        self.commands.setMaximumHeight(90)
        warning = QLabel("Anyone who has both the key file and a capture can read that traffic, passwords included. "
                         "Delete the file when you are done, and never share it.")
        warning.setWordWrap(True)
        warning.setStyleSheet("color: #b00c0c;")
        buttons = QDialogButtonBox(Standard.Save | Standard.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        box = QVBoxLayout(self)
        for w in (note, self.commands, QLabel("Key file"), row, warning, buttons):
            box.addLayout(w) if w is row else box.addWidget(w)

    def _pick(self):
        path, _ = QFileDialog.getOpenFileName(self, "Key file", self.path.text())
        if path:
            self.path.setText(path)


class RemoteDialog(QDialog):
    def __init__(self, parent, last):
        super().__init__(parent)
        self.setWindowTitle("Capture on another computer")
        self.setMinimumWidth(540)
        self.host = QLineEdit(str(last.get("host", "")))
        self.host.setPlaceholderText("user@computer, for example admin@192.168.1.10")
        self.iface = QLineEdit(str(last.get("iface", "")))
        self.iface.setPlaceholderText("Network interface there, for example en0 or eth0")
        port = last.get("port", 22)
        self.port = QSpinBox(minimum=1, maximum=65535, value=port if isinstance(port, int) else 22)
        self.sudo = QCheckBox("Use sudo there (it must not ask for a password)")
        self.sudo.setChecked(bool(last.get("sudo", False)))
        note = QLabel("This runs tcpdump on the other computer over SSH. You need to be allowed to capture there, and to sign in "
                      "with an SSH key. If you never connected to it before, first run ssh once in Terminal to accept its identity.")
        note.setWordWrap(True)
        self.error = _error()
        buttons = QDialogButtonBox(Standard.Cancel)
        buttons.addButton("Start capture", QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for label, w in (("Computer", self.host), ("Interface", self.iface), ("SSH port", self.port), ("", self.sudo),
                         ("", note), ("", self.error)):
            form.addRow(label, w)
        form.addRow(buttons)

    def settings(self):
        return {"host": self.host.text().strip(), "iface": self.iface.text().strip(), "port": self.port.value(), "sudo": self.sudo.isChecked()}

    def accept(self):
        try:
            remote_command(**self.settings())
        except CaptureError as e:
            return self.error.setText(str(e))
        super().accept()


class NamesDialog(QDialog):
    def __init__(self, parent, book):
        super().__init__(parent)
        self.setWindowTitle("Address names")
        self.resize(560, 420)
        self.book = book
        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["IP or MAC address", "Name"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAccessibleName("Address names")
        for address, name in sorted(book.table.items(), key=lambda r: r[1].lower()):
            self.add(address, name)
        self.error = _error()
        row = QHBoxLayout()
        for text, fn in (("Add", self._new), ("Delete", self._delete)):
            b = QPushButton(text)
            b.setAutoDefault(False)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            row.addWidget(b)
        row.addStretch()
        buttons = QDialogButtonBox(Standard.Save | Standard.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        box = QVBoxLayout(self)
        box.addWidget(self.table)
        box.addLayout(row)
        box.addWidget(self.error)
        box.addWidget(buttons)

    def add(self, address="", name=""):
        n = self.table.rowCount()
        self.table.insertRow(n)
        self.table.setItem(n, 0, QTableWidgetItem(address))
        self.table.setItem(n, 1, QTableWidgetItem(name))
        return n

    def _new(self):
        self.table.editItem(self.table.item(self.add(), 0))

    def _delete(self):
        for i in sorted({x.row() for x in self.table.selectedIndexes()}, reverse=True):
            self.table.removeRow(i)

    def accept(self):
        out = {}
        for i in range(self.table.rowCount()):
            address, name = (self.table.item(i, k).text().strip() for k in (0, 1))
            if address or name:
                out[address] = name
        try:
            self.book.replace(out)
        except (ValueError, OSError) as e:
            return self.error.setText(str(e))
        super().accept()
