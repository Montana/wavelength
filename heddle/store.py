"""Small JSON files in Wavelength's own folder, readable only by this user."""
import json
import os

FOLDER = os.path.expanduser("~/Library/Application Support/Wavelength")
OLD_FOLDER = os.path.expanduser("~/Library/Application Support/Heddle")  # The app's first name.


def adopt(old=OLD_FOLDER, new=FOLDER):
    """Take over the settings and logs saved under the old name, once. Returns a problem or ''."""
    if os.path.exists(new) or not os.path.isdir(old):
        return ""
    try:
        os.rename(old, new)
        path = os.path.join(new, "settings.json")
        settings, problem = load(path, dict, None)
        if settings:
            for part in settings.values():  # The log and report folders are stored as full paths.
                folder = part.get("folder") if isinstance(part, dict) else None
                if isinstance(folder, str) and (folder + "/").startswith(old + "/"):
                    part["folder"] = new + folder[len(old):]
            save(path, settings)
        return problem
    except OSError as e:
        return "The settings saved under the name Heddle could not be moved. %s" % e


def load(path, check, empty):
    """Return (value, problem). check() turns the parsed JSON into the value and may raise.

    An unreadable file is kept under another name, because the next save would replace it.
    """
    try:
        with open(path, encoding="utf-8") as f:
            return check(json.load(f)), ""
    except FileNotFoundError:
        return empty, ""
    except Exception as e:  # The file can hold anything, so check() can fail in any way.
        problem = str(e)
        try:
            os.replace(path, path + ".damaged")
            problem += "\n\nThe file was kept as %s.damaged." % path
        except OSError:
            pass
        return empty, problem


def save(path, value):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
