"""The window that answers "Why is it slow?"."""
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QCheckBox, QDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout

from . import slow, theme


class SlowWindow(QDialog):
    def __init__(self, parent, engine, capturing):
        """capturing: a function that tells whether this Mac's own traffic is being captured."""
        super().__init__(parent)
        self.setWindowTitle("Why is it slow?")
        self.setMinimumWidth(640)
        self.engine, self.capturing, self.run, self.checks, self.host = engine, capturing, None, [], ""
        self.site = QLineEdit(placeholderText="The website that feels slow, for example example.com")
        self.site.setAccessibleName("Website")
        self.go = QPushButton("Check")
        self.go.setDefault(True)
        self.go.clicked.connect(self.start)
        self.speed = QCheckBox("Also measure the speed. Takes about 15 seconds and can use 2 GB of data or more on a fast connection.")
        top = QHBoxLayout()
        top.addWidget(self.site, 1)
        top.addWidget(self.go)
        self.head, self.todo, self.more = QLabel(), QLabel(), QLabel()
        font = self.head.font()
        font.setPointSizeF(font.pointSizeF() * 1.4)
        font.setBold(True)
        self.head.setFont(font)
        self.grid, self.rows = QGridLayout(), {}
        self.grid.setColumnStretch(2, 1)
        self.grid.setHorizontalSpacing(18)
        for i, (kind, name) in enumerate(slow.NAMES.items()):
            row = [QLabel(name), QLabel(), QLabel()]
            row[2].setWordWrap(True)
            row[2].setTextFormat(Qt.TextFormat.PlainText)
            for j, label in enumerate(row):
                label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                self.grid.addWidget(label, i, j, Qt.AlignmentFlag.AlignTop)
            self.rows[kind] = row
        self.note = QLabel("The check contacts your router, your DNS servers, the website, and a test server of Apple that macOS uses too. "
                           "The speed test uses Apple's servers, and a running capture can miss packets during it.")
        self.copy = QPushButton("Copy result")
        self.copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.as_text()))
        box = QVBoxLayout(self)
        box.setSpacing(12)
        box.addLayout(top)
        box.addWidget(self.speed)
        for label in (self.head, self.todo, self.more, self.note):
            label.setWordWrap(True)
            label.setTextFormat(Qt.TextFormat.PlainText)
        for w in (self.head, self.todo):
            box.addWidget(w)
        box.addLayout(self.grid)
        box.addWidget(self.more)
        box.addStretch()
        foot = QHBoxLayout()
        foot.addWidget(self.note, 1)
        foot.addWidget(self.copy, 0, Qt.AlignmentFlag.AlignBottom)
        box.addLayout(foot)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.fill()

    def start(self):
        if self.run:
            return
        try:
            target = slow.parse_site(self.site.text())
        except slow.BadSite as e:
            self.head.setText(str(e))
            self.todo.setText("")
            return self.site.setFocus()
        self.host, self.checks = target[0], []
        run = self.run = {"new": [], "done": False, "error": "", "stop": False}
        engine = self.engine if self.capturing() else None

        def work():
            try:
                slow.check(target, engine, self.speed.isChecked(), run["new"].append, lambda: run["stop"])
            except Exception as e:  # Anything else would leave the window waiting forever.
                run["error"] = str(e) or type(e).__name__
            run["done"] = True

        threading.Thread(target=work, daemon=True).start()
        self.timer.start(100)
        self.fill()

    def poll(self):
        done = self.run["done"]  # Read first, so that no result can come in after the last look.
        while self.run["new"]:
            self.checks.append(self.run["new"].pop(0))
        if done:
            error, self.run = self.run["error"], None
            self.timer.stop()
            self.fill()
            if error:
                self.head.setText("The check did not finish.")
                self.todo.setText(error)
            return
        self.fill()

    def fill(self):
        by = {c.kind: c for c in self.checks}
        for kind, (name, status, text) in self.rows.items():
            c = by.get(kind)
            waiting = bool(self.run) and (kind != "speed" or self.speed.isChecked()) and (kind != "busy" or self.capturing())
            hint = "Start a capture first to see whether a program is slowing you down." if kind == "busy" and self.host and not self.run and not c else ""
            for label in (name, status, text):
                label.setVisible(bool(c or waiting or hint))
            word = c.status if c else "…" if waiting else ""
            if kind == "busy" and word == slow.SLOW:
                word = "Busy"
            status.setText("<span style='color:%s'>%s</span>" % (theme.ERROR, word) if word == slow.BAD else word)
            text.setText(c.text if c else hint)
        self.go.setEnabled(not self.run)
        self.go.setText("Checking…" if self.run else "Check again" if self.host else "Check")
        self.copy.setVisible(bool(self.checks) and not self.run)
        head, todo, more = self.answer()
        self.head.setText(head)
        self.todo.setText(todo)
        self.todo.setVisible(bool(todo))
        self.more.setText(more)
        self.more.setVisible(bool(more))

    def answer(self):
        if self.run:
            return "Checking your connection…", "", ""
        if not self.checks:
            return "Which website feels slow?", "Wavelength follows the way there and tells you where the time goes.", ""
        found = slow.explain(self.checks, self.host)
        if not found:
            return ("Nothing is slow right now.", "Every step to %s answered quickly. Try again at a moment when it feels slow%s." % (
                self.host, "" if self.speed.isChecked() else ", or measure the speed as well"), "")
        return found[0][0], found[0][1], "\n".join("Also: %s %s" % x for x in found[1:])

    def as_text(self):
        return "\n".join([x for x in self.answer() if x] + [""] + ["%s: %s. %s" % (slow.NAMES[c.kind], c.status, c.text) for c in self.checks])

    def done(self, code):
        if self.run:
            self.run["stop"], self.run = True, None
            self.timer.stop()
            self.checks, self.host = [], ""
            self.fill()
        super().done(code)
