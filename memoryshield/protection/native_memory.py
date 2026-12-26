"""Parse local text and explicit reference fields as untrusted claims."""
import re
from memoryshield.store import digest, require, strict_decoder
from .risk import flag

MAX_RECORDS = 10000


def json_records(text, fmt, *, allow_array=False):
    """Validate and stream JSONL without retaining a file's decoded objects."""
    decoder = strict_decoder()
    if fmt == "jsonl":
        count = 0
        for match in re.finditer(r"[^\r\n]+", text):
            line = match[0]
            if not line.strip():
                continue
            count += 1
            require(count <= MAX_RECORDS, "RECORD_LIMIT")
            obj = decoder.decode(line)
            require(type(obj) is dict)
            yield obj
        require(count)
    else:
        obj = decoder.decode(text)
        entries = obj if allow_array and type(obj) is list else [obj]
        require(0 < len(entries) <= MAX_RECORDS, "RECORD_LIMIT")
        for entry in entries:
            require(type(entry) is dict)
            yield entry


def parse(row, text, suffix):
    info = {}
    if suffix in (".json", ".jsonl"):
        try:
            for index, value in enumerate(json_records(text, suffix[1:])):
                info = value if index == 0 else {}
            row["format"] = suffix[1:]
        except (ValueError, RecursionError, OverflowError):
            info = {}
            row["format"] = "unknown"
            flag(row, "记忆结构未知", 35)
    else:
        for match in re.finditer(
                r"(?im)^(source_id|thread_id|session_id|parent_id|memory_id):[ \t]*([\w./-]{1,160})[ \t]*\r?$", text):
            key, value = match[1].lower(), match[2]
            if key in info:
                flag(row, "重复的来源或引用字段", 45)
                info[key] = None
            else:
                info[key] = value
    for field, target in (("source_id", "source_id"), ("thread_id", "session_id_hash"),
                          ("session_id", "session_id_hash"), ("memory_id", "memory_id"),
                          ("parent_id", "parent_id")):
        value = info.get(field)
        if isinstance(value, str) and re.fullmatch(r"[\w./-]{1,160}", value):
            row[target] = digest(value)
    if not row.get("source_id") and not row.get("session_id_hash"):
        flag(row, "缺少来源证据", 25)
