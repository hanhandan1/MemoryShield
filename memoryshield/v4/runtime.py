"""Optional hook adapter. Never open a supplied transcript, cwd or tool argument."""
import re
import time
from memoryshield.protection.discovery import safe, read
from memoryshield.store import require, uid, encode, strict_json
from ops.vault import exclusive
from .observe import hook, HOOKS

END_OF_CALENDAR = 253402300800  # First instant after 9999-12-31 UTC.


def capture(root, stream):
    data = stream.read(1048577)
    require(len(data)<=1048576)
    event = hook(strict_json(data))
    folder = root/"events"
    safe(folder,missing=True)
    folder.mkdir(parents=True,exist_ok=True)
    event.update(at=time.time(),id=uid())
    exclusive(folder/(event["id"]+".json"),encode(event).encode())


def _read_event(path):
    raw, _ = read(path)
    require(len(raw) < 1024, "EVENT_SIZE")
    row = strict_json(raw)
    required = {"at", "event", "session", "id"}
    optional = {"turn_id", "agent_id", "tool_name"}
    require(type(row) is dict and required <= row.keys() <= required | optional
            and type(row["event"]) is str and row["event"] in HOOKS
            and type(row["at"]) in (int, float) and 0 <= row["at"] < END_OF_CALENDAR
            and row["id"] == path.stem, "EVENT_FORMAT")
    for key in row.keys() - {"at", "event"}:
        length = 32 if key == "id" else 16
        value = row[key]
        require(type(value) is str and len(value) == length and re.fullmatch("[0-9a-f]+", value),
                "EVENT_FORMAT")
    return row


def import_events(root, archive):
    folder = root/"events"
    if not safe(folder,missing=True):
        return 0
    state = archive.load()
    rows = {r["id"]:r for r in state.get("hooks",[])}
    for n,path in enumerate(folder.glob("*.json")):
        require(n<10000,"EVENT_LIMIT")
        r = _read_event(path)
        require(r["id"] not in rows or rows[r["id"]] == r, "EVENT_CHANGED")
        rows[r["id"]] = r
    recent = sorted(rows.values(), key=lambda r:(r["at"], r["id"]))[-1000:]
    if recent != state.get("hooks", []):
        state["hooks"] = recent
        archive.save(state)
    return len(recent)
