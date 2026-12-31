import json
import os
from datetime import datetime, timezone


def read(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def add(path, entry):
    entries = read(path)
    entry["time"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    entries.append(entry)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(entries, fh, ensure_ascii=False, indent=2)
    os.replace(path + ".tmp", path)
