"""Capture rules: which live packets are stored at all."""
import os

from . import store
from .filters import FilterError, compile_filter

ACTIONS = {"ignore": "Ignore", "keep": "Keep"}


def clean(rule):
    action, text = rule.get("action", "ignore"), str(rule.get("filter", "")).strip()
    if action not in ACTIONS:
        raise FilterError("The capture rule has an unknown action.")
    if compile_filter(text, stored=False) is None:
        raise FilterError("Enter a filter for this capture rule.")
    return {"on": bool(rule.get("on", True)), "action": action, "filter": text}


class Gate:
    """The first rule that matches decides. Other packets are stored unless there is a Keep rule."""

    def __init__(self, path=None):
        self.path = path or os.path.join(store.FOLDER, "capture-rules.json")
        self.items, self.problem = store.load(self.path, lambda raw: [clean(r) for r in raw], [])
        self._arm()

    def _arm(self):
        on = [r for r in self.items if r["on"]]
        # Replaced as one value, because the decode thread reads it.
        self.active = ([(compile_filter(r["filter"], stored=False), r["action"] == "keep") for r in on],
                       not any(r["action"] == "keep" for r in on)) if on else None

    def replace(self, items):
        """Raises FilterError or OSError, changing nothing."""
        items = [clean(r) for r in items]
        store.save(self.path, items)
        self.items = items
        self._arm()

    def summary(self):
        if not self.active:
            return "Everything is stored."
        return "Packets that match no rule are stored." if self.active[1] else \
            "Only packets that match a Keep rule are stored."


def allows(active, p):
    rules, rest = active
    for match, keep in rules:
        if match(p):
            return keep
    return rest
