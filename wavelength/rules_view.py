"""The Rules tab: saved filters, alarms and a list of alerts."""
import time

from PySide6.QtCore import QProcess, QProcessEnvironment, Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
                               QHBoxLayout, QLabel, QLineEdit, QPushButton, QSpinBox, QSplitter,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from .filters import FilterError
from . import gate
from .rules import SOUNDS, clean, command, describe

Role = Qt.ItemDataRole
MAX_ALERTS = 500
KINDS = [("none", "Nothing, just save the filter"), ("match", "Packets match the filter"),
         ("traffic", "Matching traffic is high")]


def play_sound(name):
    if name in SOUNDS:
        QProcess.startDetached("/usr/bin/afplay", ["/System/Library/Sounds/%s.aiff" % name])


def run_command(alert):
    """Start a rule's program. Text from packets goes into the environment, never into the command."""
    parts = command(alert.actions["run"])
    p, env = QProcess(), QProcessEnvironment.systemEnvironment()
    for key, value in (("RULE", alert.rule), ("TEXT", alert.text), ("SOURCE", alert.packet.src),
                       ("DESTINATION", alert.packet.dst), ("PROTOCOL", alert.packet.proto)):
        env.insert("WAVELENGTH_" + key, value.replace("\0", ""))
    p.setProgram(parts[0])
    p.setArguments(parts[1:])
    p.setProcessEnvironment(env)
    p.setStandardOutputFile(QProcess.nullDevice())
    p.setStandardErrorFile(QProcess.nullDevice())
    return bool(p.startDetached())


class RuleDialog(QDialog):
    def __init__(self, parent, rule):
        super().__init__(parent)
        self.setWindowTitle("Rule")
        self.setMinimumWidth(480)
        self.rule = rule
        self.name = QLineEdit(rule.get("name", ""))
        self.name.setPlaceholderText("Uses the filter if left empty")
        self.filter = QLineEdit(rule.get("filter", ""))
        self.filter.setPlaceholderText("For example: ip 192.168.1.20")
        self.kind = QComboBox()
        for key, text in KINDS:
            self.kind.addItem(text, key)
        self.kind.setCurrentIndex(max(0, self.kind.findData(rule.get("alarm", "match"))))
        spin = lambda top, value, tail: QSpinBox(minimum=1, maximum=top, value=value, suffix=tail,
                                                 groupSeparatorShown=True)
        self.count = spin(100_000, rule.get("count", 1), " packets")
        self.seconds = spin(3600, rule.get("seconds", 10), " seconds")
        self.kbps = spin(100_000_000, rule.get("kbps", 1000), " KB/s")
        self.notify = QCheckBox("Also show a macOS notification")
        self.notify.setChecked(rule.get("notify", True))
        self.sound = QComboBox()
        self.sound.addItem("No sound", "")
        for name in SOUNDS:
            self.sound.addItem(name, name)
        self.sound.setCurrentIndex(max(0, self.sound.findData(rule.get("sound", ""))))
        self.sound.activated.connect(lambda: play_sound(self.sound.currentData()))
        self.run = QLineEdit(rule.get("run", ""))
        self.run.setPlaceholderText("Optional, for example: /usr/bin/say \"Wavelength alarm\"")
        self.run.setToolTip("Runs under your account, without a shell. The alert is passed in the environment as\n"
                            "WAVELENGTH_RULE, WAVELENGTH_TEXT, WAVELENGTH_SOURCE, WAVELENGTH_DESTINATION and WAVELENGTH_PROTOCOL.")
        self.log = QCheckBox("Start logging this capture to disk")
        self.log.setChecked(rule.get("log", False))
        self.error = QLabel()
        self.error.setWordWrap(True)
        self.error.setStyleSheet("color: #b00c0c;")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.form = QFormLayout(self)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for label, w in (("Name", self.name), ("Filter", self.filter), ("Alert when", self.kind),
                         ("At least", self.count), ("Within", self.seconds), ("Limit", self.kbps),
                         ("", self.notify), ("Sound", self.sound), ("Run program", self.run), ("", self.log),
                         ("", self.error)):
            self.form.addRow(label, w)
        self.form.addRow(buttons)
        self.kind.currentIndexChanged.connect(self._show_fields)
        self._show_fields()

    def _show_fields(self):
        kind = self.kind.currentData()
        for w, on in ((self.count, kind == "match"), (self.seconds, kind == "match"),
                      (self.kbps, kind == "traffic"), (self.notify, kind != "none"),
                      (self.sound, kind != "none"), (self.run, kind != "none"), (self.log, kind != "none")):
            self.form.setRowVisible(w, on)

    def accept(self):
        try:
            self.rule = clean({"on": self.rule.get("on", True), "name": self.name.text(), "filter": self.filter.text(),
                               "alarm": self.kind.currentData(), "count": self.count.value(),
                               "seconds": self.seconds.value(), "kbps": self.kbps.value(),
                               "notify": self.notify.isChecked(), "sound": self.sound.currentData(),
                               "run": self.run.text(), "log": self.log.isChecked()})
        except FilterError as e:
            self.error.setText(str(e))
            return
        super().accept()


class GateDialog(QDialog):
    def __init__(self, parent, rule):
        super().__init__(parent)
        self.setWindowTitle("Capture rule")
        self.setMinimumWidth(480)
        self.rule = rule
        self.action = QComboBox()
        for key, text in (("ignore", "Ignore matching packets"), ("keep", "Keep matching packets")):
            self.action.addItem(text, key)
        self.action.setCurrentIndex(max(0, self.action.findData(rule.get("action", "ignore"))))
        self.filter = QLineEdit(rule.get("filter", ""))
        self.filter.setPlaceholderText("For example: ip 192.168.1.20, or process Safari")
        self.error = QLabel()
        self.error.setWordWrap(True)
        self.error.setStyleSheet("color: #b00c0c;")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        for label, w in (("Action", self.action), ("Filter", self.filter), ("", self.error)):
            form.addRow(label, w)
        form.addRow(buttons)

    def accept(self):
        try:
            self.rule = gate.clean({"on": self.rule.get("on", True), "action": self.action.currentData(),
                                    "filter": self.filter.text()})
        except FilterError as e:
            self.error.setText(str(e))
            return
        super().accept()


class GateView(QWidget):
    """Capture rules: what is stored during a live capture."""
    failed = Signal(str)

    def __init__(self, rules):
        super().__init__()
        self.gate = rules
        self.list = RulesView._table(["Action", "Filter"], (160, 600), "Capture rules")
        self.list.itemChanged.connect(self._toggled)
        self.list.itemDoubleClicked.connect(lambda *_: self.edit())
        self.list.itemSelectionChanged.connect(self._enable)
        self.buttons, row = {}, QHBoxLayout()
        for text, fn in (("Add rule…", self.add), ("Edit…", self.edit), ("Delete", self.delete),
                         ("Move up", lambda: self.move_rule(-1)), ("Move down", lambda: self.move_rule(1))):
            b = self.buttons[text] = QPushButton(text)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            row.addWidget(b)
        row.addStretch()
        note = QLabel("Ignored packets are never stored, logged or checked by alarms. The first rule that matches decides. "
                      "Rules apply to live captures from the moment you change them, not to files.")
        note.setWordWrap(True)
        self.caption = QLabel()
        box = QVBoxLayout(self)
        for w in (note, row, self.list, self.caption):
            box.addLayout(w) if w is row else box.addWidget(w)
        self.fill()

    def fill(self, select=None):
        self.list.blockSignals(True)
        self.list.clear()
        for r in self.gate.items:
            it = QTreeWidgetItem(self.list, [gate.ACTIONS[r["action"]], r["filter"]])
            it.setCheckState(0, Qt.CheckState.Checked if r["on"] else Qt.CheckState.Unchecked)
        self.list.blockSignals(False)
        if select is not None and self.gate.items:
            self.list.setCurrentItem(self.list.topLevelItem(max(0, min(select, len(self.gate.items) - 1))))
        self.caption.setText(self.gate.summary())
        self._enable()

    def index(self):
        items = self.list.selectedItems()
        return self.list.indexOfTopLevelItem(items[0]) if items else None

    def _enable(self):
        i = self.index()
        for text, b in self.buttons.items():
            b.setEnabled(text.startswith("Add") or i is not None and not (text == "Move up" and i == 0) and
                         not (text == "Move down" and i == len(self.gate.items) - 1))

    def store(self, items, select=None):
        try:
            self.gate.replace(items)
        except (OSError, FilterError) as e:
            self.failed.emit(str(e))
        self.fill(select)

    def _toggled(self, it, _):
        items = [dict(r) for r in self.gate.items]
        items[self.list.indexOfTopLevelItem(it)]["on"] = it.checkState(0) == Qt.CheckState.Checked
        try:  # Rebuilding the list inside its own signal is unsafe, so only save here.
            self.gate.replace(items)
        except OSError as e:
            self.failed.emit(str(e))
        self.caption.setText(self.gate.summary())

    def add(self, text="", action="ignore"):
        d = GateDialog(self, {"filter": text, "action": action})
        if d.exec():
            self.store(self.gate.items + [d.rule], len(self.gate.items))

    def edit(self):
        i = self.index()
        if i is not None:
            d = GateDialog(self, self.gate.items[i])
            if d.exec():
                self.store(self.gate.items[:i] + [d.rule] + self.gate.items[i + 1:], i)

    def delete(self):
        i = self.index()
        if i is not None:
            self.store(self.gate.items[:i] + self.gate.items[i + 1:], i)

    def move_rule(self, by):
        i, items = self.index(), list(self.gate.items)
        if i is not None and 0 <= i + by < len(items):
            items[i], items[i + by] = items[i + by], items[i]
            self.store(items, i + by)


class WatchBar(QWidget):
    """Switches for the alarms that need no filter."""
    changed = Signal()
    forget = Signal()

    def __init__(self, watch):
        super().__init__()
        self.watch, self.boxes = watch, {}
        row, tips = QHBoxLayout(self), {
            "device": "A network card that Wavelength has not seen before sends something",
            "address": "An address that Wavelength has not seen before, and that has no custom name, is in use",
            "program": "A program uses the network for the first time since Wavelength started keeping track",
            "everywhere": "Also alert for addresses on the internet. Expect many alerts.",
            "notify": "Show these alerts as macOS notifications too"}
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(QLabel("Alert on"))
        for key, text in (("device", "New device"), ("address", "Unknown local address"), ("everywhere", "Unknown internet address"),
                          ("program", "Program new to the network"), ("notify", "Notify")):
            b = self.boxes[key] = QCheckBox(text)
            b.setChecked(watch.settings[key])
            b.setToolTip(tips[key])
            b.toggled.connect(self._store)
            row.addWidget(b)
        self.note = QLabel()
        row.addWidget(self.note, 1)
        again = QPushButton("Learn again…")
        again.setToolTip("Forget all known devices, addresses and programs")
        again.clicked.connect(self.forget)
        row.addWidget(again)
        self._store_enabled()

    def _store_enabled(self):
        self.boxes["everywhere"].setEnabled(self.boxes["address"].isChecked())

    def _store(self):
        self.watch.settings = {k: b.isChecked() for k, b in self.boxes.items()}
        self._store_enabled()
        self.changed.emit()

    def refresh(self):
        left = self.watch.learning()
        self.note.setText("Learning what is normal for %d more min of capture." % -(-left // 60) if left else "")


class RulesView(QWidget):
    use_filter = Signal(str)
    show_packet = Signal(object)
    start_log = Signal(str)
    failed = Signal(str)

    def __init__(self, rules, watch):
        super().__init__()
        self.rules, self.watch_bar = rules, WatchBar(watch)
        self.list = self._table(["Name", "Filter", "Alarm", "Last alert"], (220, 380, 260, 120), "Rules")
        self.list.itemChanged.connect(self._toggled)
        self.list.itemDoubleClicked.connect(lambda *_: self.edit())
        self.list.itemSelectionChanged.connect(self._enable)
        self.alerts = self._table(["Time", "Rule", "What happened"], (100, 220, 700), "Alerts")
        self.alerts.itemDoubleClicked.connect(lambda it, _: self.show_packet.emit(it.data(0, Role.UserRole)))
        self.alerts.setToolTip("Double-click an alert to go to its packet")
        self.last = {}

        row = QHBoxLayout()
        self.buttons = {}
        for text, fn in (("Add rule…", self.add), ("Edit…", self.edit), ("Delete", self.delete),
                         ("Filter packets with this", self.use)):
            b = self.buttons[text] = QPushButton(text)
            b.clicked.connect(lambda _=False, fn=fn: fn())
            row.addWidget(b)
        row.addStretch()
        top, box = QWidget(), QVBoxLayout()
        box.setContentsMargins(0, 0, 0, 0)
        box.addLayout(row)
        box.addWidget(self.list)
        top.setLayout(box)
        low, box = QWidget(), QVBoxLayout()
        box.setContentsMargins(0, 0, 0, 0)
        head = QHBoxLayout()
        self.caption = QLabel()
        clear = QPushButton("Clear alerts")
        clear.clicked.connect(self.clear_alerts)
        head.addWidget(self.caption)
        head.addStretch()
        head.addWidget(clear)
        box.addWidget(self.watch_bar)
        box.addLayout(head)
        box.addWidget(self.alerts)
        low.setLayout(box)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setChildrenCollapsible(False)
        split.addWidget(top)
        split.addWidget(low)
        QVBoxLayout(self).addWidget(split)
        self.fill()
        self.clear_alerts()

    @staticmethod
    def _table(heads, widths, name):
        t = QTreeWidget()
        t.setHeaderLabels(heads)
        t.setRootIsDecorated(False)
        t.setAlternatingRowColors(True)
        t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        t.setAccessibleName(name)
        for i, w in enumerate(widths):
            t.header().resizeSection(i, w)
        return t

    def fill(self, select=None):
        self.list.blockSignals(True)
        self.list.clear()
        for r in self.rules.items:
            it = QTreeWidgetItem(self.list, [r["name"], r["filter"] or "All traffic", describe(r), self.last.get(r["name"], "")])
            it.setCheckState(0, Qt.CheckState.Checked if r["on"] else Qt.CheckState.Unchecked)
        self.list.blockSignals(False)
        if select is not None and self.rules.items:
            self.list.setCurrentItem(self.list.topLevelItem(min(select, len(self.rules.items) - 1)))
        self._enable()

    def index(self):
        items = self.list.selectedItems()
        return self.list.indexOfTopLevelItem(items[0]) if items else None

    def _enable(self):
        for text, b in self.buttons.items():
            b.setEnabled(text.startswith("Add") or self.index() is not None)

    def _store(self, items, select=None):
        try:
            self.rules.replace(items)
        except (OSError, FilterError) as e:
            self.failed.emit(str(e))
        self.fill(select)

    def _toggled(self, it, _):
        i = self.list.indexOfTopLevelItem(it)
        items = [dict(r) for r in self.rules.items]
        items[i]["on"] = it.checkState(0) == Qt.CheckState.Checked
        # Rebuilding the list inside its own signal is unsafe, so only save here.
        try:
            self.rules.replace(items)
        except OSError as e:
            self.failed.emit(str(e))

    def add(self, text=""):
        d = RuleDialog(self, {"filter": text})
        if d.exec():
            self._store(self.rules.items + [d.rule], len(self.rules.items))

    def edit(self):
        i = self.index()
        if i is not None:
            d = RuleDialog(self, self.rules.items[i])
            if d.exec():
                self._store(self.rules.items[:i] + [d.rule] + self.rules.items[i + 1:], i)

    def delete(self):
        i = self.index()
        if i is not None:
            self._store(self.rules.items[:i] + self.rules.items[i + 1:], i)

    def use(self):
        i = self.index()
        if i is not None:
            self.use_filter.emit(self.rules.items[i]["filter"])

    def add_alerts(self, alerts):
        for a in alerts:
            when = time.strftime("%H:%M:%S", time.localtime(a.ts))
            it = QTreeWidgetItem([when, a.rule, a.text])
            it.setData(0, Role.UserRole, a.packet)
            self.alerts.insertTopLevelItem(0, it)
            self.last[a.rule] = when
            if a.actions:
                play_sound(a.actions["sound"])
                if a.actions["run"] and not run_command(a):
                    it.setText(2, a.text + " (The program could not be started.)")
                if a.actions["log"]:
                    self.start_log.emit(a.rule)
            if a.notify:  # Passed as arguments, so packet contents can't run as script.
                QProcess.startDetached("osascript", [
                    "-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
                    "-e", "end run", "Wavelength: " + a.rule, a.text])
        while self.alerts.topLevelItemCount() > MAX_ALERTS:
            self.alerts.takeTopLevelItem(MAX_ALERTS)
        self.list.blockSignals(True)
        for i, r in enumerate(self.rules.items):
            self.list.topLevelItem(i).setText(3, self.last.get(r["name"], ""))
        self.list.blockSignals(False)
        self._caption()

    def clear_alerts(self):
        self.alerts.clear()
        self._caption()

    def _caption(self):
        n = self.alerts.topLevelItemCount()
        self.caption.setText("%d alert%s" % (n, "" if n == 1 else "s") if n else
                             "No alerts yet. Alarms are checked during live capture.")
