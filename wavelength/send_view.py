"""The window for sending packets."""
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QCheckBox, QComboBox, QDialog, QFormLayout, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QSizePolicy, QSpinBox

from . import send


class SendWindow(QDialog):
    def __init__(self, parent, interfaces, iface, packet=None):
        """interfaces: [(text, name)]. packet: a captured packet to start from."""
        super().__init__(parent)
        self.setWindowTitle("Send a packet")
        self.setMinimumWidth(620)
        self.link, self.job = packet.link if packet else 1, None
        self.iface = QComboBox()
        for text, name in interfaces:
            self.iface.addItem(text, name)
        self.iface.setCurrentIndex(max(0, self.iface.findData(iface)))
        self.start = QComboBox()
        self.start.addItem("The packet you chose" if packet else "Choose an example…")
        self.start.addItems(send.TEMPLATES)
        self.start.activated.connect(self.fill)
        self.bytes = QPlainTextEdit()
        self.bytes.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.bytes.setAccessibleName("Bytes of the packet in hex")
        self.bytes.setMinimumHeight(190)
        self.bytes.textChanged.connect(self.look)
        self.repair = QCheckBox("Correct lengths and checksums before sending")
        self.repair.setChecked(True)
        self.repair.toggled.connect(self.look)
        self.count = QSpinBox(minimum=1, maximum=send.MOST, value=1, suffix=" times")
        self.pause = QSpinBox(minimum=send.SHORTEST, maximum=60_000, value=1000, suffix=" ms apart")
        often = QHBoxLayout()
        often.addWidget(self.count)
        often.addWidget(self.pause)
        often.addStretch()
        self.preview, self.error, self.done_text = QLabel(), QLabel(objectName="error"), QLabel()
        note = QLabel("Only send to computers and networks that you own or have permission to test. "
                      "Start a capture to see your packet and any answer.")
        for label in (self.preview, self.error, note):
            label.setWordWrap(True)
            label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
        self.preview.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.preview.setMinimumHeight(self.preview.fontMetrics().lineSpacing() * 2 + 4)
        self.preview.setTextFormat(Qt.TextFormat.PlainText)  # It can quote the packet.
        self.go = QPushButton("Send")
        self.go.clicked.connect(self.toggle)
        foot = QHBoxLayout()
        foot.addWidget(self.done_text, 1)
        foot.addWidget(self.go)
        form = QFormLayout(self)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for name, w in (("Interface", self.iface), ("Start from", self.start), ("Bytes", self.bytes), ("", self.repair), ("This is", self.preview),
                        ("Send it", often), ("", note), ("", self.error)):
            form.addRow(name, w)
        form.addRow(foot)
        self.original = send.as_hex(packet.data) if packet else ""
        self.cut = bool(packet and len(packet.data) < packet.length)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.bytes.setPlainText(self.original)
        self.look()

    def fill(self, n):
        self.error.setText("")
        if n == 0:
            return self.bytes.setPlainText(self.original)
        try:
            data = send.template(n - 1, self.iface.currentData() or "")
        except send.SendError as e:
            self.start.setCurrentIndex(0)
            return self.error.setText(str(e))
        self.link, self.cut = 1, False
        self.bytes.setPlainText(send.as_hex(data))

    def data(self):
        data = send.parse_hex(self.bytes.toPlainText())
        return send.repair(self.link, data) if self.repair.isChecked() else data

    def look(self):
        try:
            text = send.describe(self.link, self.data())
            if self.cut:
                text += ". Its end was not captured."
            ok = True
        except send.SendError as e:
            text, ok = str(e), False
        self.preview.setText(text)
        self.go.setEnabled(ok or bool(self.job))

    def toggle(self):
        if self.job:
            self.job["stop"] = True
            return
        self.error.setText("")
        job = self.job = {"stop": False, "sent": 0, "error": "", "done": False}
        args = self.iface.currentData() or "", self.link, self.data(), self.count.value(), self.pause.value()

        def work():
            try:
                send.send(*args, lambda: job["stop"], lambda n: job.update(sent=n))
            except send.SendError as e:
                job["error"] = str(e)
            except Exception as e:  # Anything else would leave the button on Stop forever.
                job["error"] = str(e) or type(e).__name__
            job["done"] = True

        threading.Thread(target=work, daemon=True).start()
        self.go.setText("Stop")
        self.timer.start(50)

    def poll(self):
        job = self.job
        done = job["done"]
        self.done_text.setText("%d of %d sent" % (job["sent"], self.count.value()))
        if done:
            self.timer.stop()
            self.job = None
            self.go.setText("Send")
            self.error.setText(job["error"])

    def done(self, code):
        if self.job:
            self.job["stop"] = True
        self.timer.stop()
        super().done(code)
