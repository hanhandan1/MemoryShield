"""Operator-only signed reference checkpoints. Original database and key are required."""
import argparse
import json
import sqlite3
from .keyfile import load_key
from pathlib import Path
from . import Shield
from .authority import Authority, create_key
from .store import Denied, require


def load_file(path):
    require(path.is_file() and path.stat().st_size <= 32*1024*1024, "FILE_SIZE")
    data = json.loads(path.read_text(encoding="utf8"))
    require(type(data) is dict, "INVALID_RECEIPT")
    return data


def save_new(path, data):
    raw = json.dumps(data,ensure_ascii=False,indent=2).encode("utf8")
    require(len(raw)<=32*1024*1024,"FILE_SIZE")
    with path.open("xb") as f:
        f.write(raw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=("keygen","export","check","restore","anchor","rekey"))
    ap.add_argument("--key", required=True, type=Path, help="Use *.dpapi.key for Windows user protection")
    ap.add_argument("--db", type=Path)
    ap.add_argument("--file", type=Path)
    ap.add_argument("--project", default="P")
    ap.add_argument("--anchor", type=Path, help="Latest independently held signed ledger minimum")
    ap.add_argument("--new-key", type=Path, help="Separate new 32-byte key for rekey")
    ap.add_argument("--out", type=Path, help="New destination for rekey")
    a = ap.parse_args()
    require(a.anchor is None or a.action in ("check","restore"),"INVALID_OPTIONS")
    require(a.action=="rekey" or (a.new_key is None and a.out is None),"INVALID_OPTIONS")
    if a.action == "keygen":
        create_key(a.key)
        return
    require(a.db and a.db.is_file() and a.file)
    auth = Authority(load_key(a.key))
    mode = "rw" if a.action=="restore" else "ro"
    with Shield(a.db, ("local",a.project,"owner"),open_mode=mode) as s:
        if a.action in ("export","anchor"):
            data = auth.checkpoint(s) if a.action=="export" else auth.anchor(s)
            save_new(a.file,data)
            print("Saved",a.action)
            return
        snapshot = load_file(a.file)
        if a.action=="rekey":
            require(a.new_key and a.out,"NEW_KEY_REQUIRED")
            replacement = Authority(load_key(a.new_key))
            save_new(a.out,auth.rekey(s,snapshot,replacement))
            print("New envelope saved. Original key and file unchanged.")
            return
        anchor = load_file(a.anchor) if a.anchor else None
        if anchor is None:
            print("No external ledger anchor supplied. Checking the current database only.")
        plan = auth.preview(s,snapshot,anchor=anchor)
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        if a.action == "restore" and any(r["action"]=="RESTORE" for r in plan["actions"]):
            require(input("仅恢复列出的合格空位 / Type YES to restore: ")=="YES", "CANCELLED")
            print(auth.restore(s,snapshot,plan,s.approve("recover",plan),anchor=anchor))


if __name__=="__main__":
    try:
        main()
    except (Denied, OSError, ValueError, EOFError, sqlite3.Error) as exc:
        raise SystemExit(str(exc)) from None
