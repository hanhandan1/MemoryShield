"""Bounded allowlist discovery. Reject reparse points, hard links and special files."""
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat

from memoryshield.store import digest, require
from . import native_memory, instructions, skill_audit, risk

MAX_SIZE = 2 * 1024 * 1024
TEXT = {".md", ".txt", ".json", ".jsonl", ".toml", ".yaml", ".yml", ".py", ".ps1",
        ".sh", ".js", ".mjs", ".bat", ".cmd", ".tsx", ".ts", ".html", ".rst", ".csv"}
GLOBAL = ("AGENTS.md", "AGENTS.override.md", "config.toml")


def codex_home():
    return Path(os.environ.get("CODEX_HOME") or Path.home()/".codex").absolute()


def safe(path, missing=False):
    require(not path.drive.startswith("\\\\"), "REMOTE_ROOT")
    for part in (*reversed(path.parents), path):
        try:
            st = part.lstat()
        except FileNotFoundError:
            if missing:
                return
            raise
        require(not stat.S_ISLNK(st.st_mode) and not getattr(st, "st_file_attributes", 0) & 1024,
                "UNSAFE_LINK")
        if part != path:
            require(stat.S_ISDIR(st.st_mode), "NOT_DIRECTORY")
    return st


def read(path, *, limit=MAX_SIZE):
    st = safe(path)
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "UNSAFE_FILE")
    require(st.st_size <= limit, "OVERSIZE")
    with path.open("rb") as stream:
        require(os.path.samestat(st, os.fstat(stream.fileno())), "CHANGED")
        raw = stream.read(st.st_size + 1)
    after = safe(path)
    require(len(raw) == st.st_size == after.st_size and after.st_nlink == 1 and os.path.samestat(st, after)
            and st.st_mtime_ns == after.st_mtime_ns, "CHANGED")
    return raw, st


@dataclass
class Asset:
    path: Path
    row: dict


def analyze(path, kind, source, relative):
    raw, st = read(path)
    ident = digest([source, relative.as_posix()])
    label = path.name if kind in ("config", "instruction") else kind+"-"+ident[:10]
    row = dict(id=ident, label=label, kind=kind, source=source, size=len(raw),
               sha256=sha256(raw).hexdigest(), created=getattr(st, "st_birthtime", None),
               modified=st.st_mtime, format="unknown", reasons=[], score=0, level="正常",
               policies=[], nonempty=bool(raw.strip()))
    suffix = path.suffix.lower()
    if kind == "skill":
        row["manifest"] = path.name.lower() == "skill.md"
        if source == "插件缓存" and len(relative.parts) >= 4:
            import re
            if re.fullmatch(r"[0-9.]{1,32}", relative.parts[2]):
                row["version"] = relative.parts[2]
    try:
        if suffix not in (TEXT if kind != "memory" else {".md", ".txt", ".json", ".jsonl"}):
            raise ValueError
        text = raw.decode("utf-8-sig")
        if "\0" in text:
            raise ValueError
    except ValueError:
        risk.flag(row, "未知格式，仅校验摘要", 30)
        return Asset(path, row)
    row.update(format=suffix[1:], nonempty=bool(text.strip()))
    risk.inspect(row, text)
    if kind == "memory":
        native_memory.parse(row, text, suffix)
    elif kind == "config":
        instructions.configuration(row, text)
    elif kind == "skill":
        skill_audit.inspect_skill(row, text, path)
    return Asset(path, row)


def discover(home, user_skills=None):
    home = Path(home).absolute()
    require(safe(home) and home.is_dir(), "HOME")
    assets, issues, stores = {}, [], {}
    remaining = 128 * 1024 * 1024
    count = 0

    def visit(path, kind, source, root, depth=0, optional=False):
        nonlocal remaining, count
        if count >= 20000:
            return
        count += 1
        try:
            st = safe(path)
            relative = path.relative_to(root)
            if stat.S_ISDIR(st.st_mode):
                require(kind in ("skill", "memory") and depth < 18, "SCOPE")
                with os.scandir(path) as entries:
                    for entry in entries:
                        if count >= 20000:
                            break
                        if entry.name not in (".git", "__pycache__", ".venv", "node_modules"):
                            visit(path/entry.name, kind, source, root, depth+1)
                return
            # Plugin caches also contain unrelated software. Only collect skills subtrees.
            if source == "插件缓存" and "skills" not in relative.parts[:-1]:
                return
            require(st.st_size <= MAX_SIZE, "OVERSIZE")
            require(st.st_size <= remaining, "BUDGET")
            remaining -= st.st_size
            asset = analyze(path, kind, source, relative)
            assets[asset.row["id"]] = asset
        except FileNotFoundError:
            if not optional:
                issues.append([source, "DISAPPEARED"])
        except (OSError, ValueError, RecursionError) as e:
            from memoryshield.store import Denied
            issues.append([source, str(e) if isinstance(e, Denied) else "UNREADABLE"])

    for name in GLOBAL:
        visit(home/name, "config" if name.endswith("toml") else "instruction", "全局", home, optional=True)
    for name in ("memories", "memories_v2"):
        try:
            st = safe(home/name, missing=True)
            stores[name] = "未发现" if st is None else "已发现"
            if st:
                require(stat.S_ISDIR(st.st_mode))
                visit(home/name, "memory", name, home/name)
        except (ValueError, OSError):
            stores[name] = "不可读"
            issues.append([name, "UNSAFE_STORE"])
    for root, source in ((home/"skills", "本机技能"), (home/"plugins"/"cache", "插件缓存"),
                         (user_skills, "用户技能")):
        if root is not None:
            root = Path(root).absolute()
            visit(root, "skill", source, root, optional=True)
    if count >= 20000:
        issues.append(["扫描", "ENTRY_LIMIT"])
    return assets, issues, stores
