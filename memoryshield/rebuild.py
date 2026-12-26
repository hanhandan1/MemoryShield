"""Offline operator-only rebuild. Never promote an old value or a proposal."""
import argparse
import json
from pathlib import Path
import sqlite3
from . import Shield
from .authority import Authority
from .keyfile import load_key
from .checkpoint import load_file, save_new
from .store import Denied, digest, require, valid


def _plan(s, auth, anchor, evidence):
    require(s.actor == "operator", "OPERATOR_ONLY")
    claim = auth.verify(s, "ledger-v1", anchor)
    state = s.status()
    require(state["frozen"] == 1, "NOT_FROZEN")
    require(state == claim["state"] and auth._bound_state(s, state) == claim, "STALE_ANCHOR")
    require(type(evidence) is list and 1 <= len(evidence) <= 1000, "EVIDENCE")
    keys, origins = set(), set()
    updated = []
    for item in evidence:
        require(type(item) is dict and set(item) == {"key","kind","value","origin"}, "EVIDENCE")
        key, origin = valid(item["key"]), valid(item["origin"], 256)
        valid(item["value"], 8192)
        require(key not in keys and origin not in origins, "DUPLICATE")
        h = s.head(key)
        require(h and not h["deleted"] and h["kind"] == item["kind"]
                and item["kind"] in ("fact","preference"), "KEY_NOT_ALLOWED")
        require(not s.one("SELECT 1 FROM nodes WHERE s=? AND origin=?", origin), "SOURCE_USED")
        updated.append(dict(key=key, kind=h["kind"], revision=h["revision"]+1, origin=origin))
        keys.add(key)
        origins.add(origin)
    cleared = [k for k, in s.sql("SELECT k FROM heads WHERE s=? AND deleted=0 ORDER BY k")
               if k not in keys]
    count = s.one("SELECT count(*) FROM nodes WHERE s=?")[0]
    return dict(state=state, anchor=digest(anchor), evidence=digest(evidence),
                quarantine_total=count, republish=updated, leave_empty=cleared)


def preview(s, auth, anchor, evidence):
    with s.transaction():
        return _plan(s, auth, anchor, evidence)


def apply(s, auth, anchor, evidence, plan, token):
    require(s.actor == "operator", "OPERATOR_ONLY")
    auth.verify(s, "ledger-v1", anchor)
    require(plan["anchor"] == digest(anchor) and plan["evidence"] == digest(evidence), "STALE_PLAN")

    def commit():
        s.consume("rebuild", plan, token)
        require(plan == _plan(s, auth, anchor, evidence), "STALE_PLAN")
        s.sql("""INSERT OR IGNORE INTO blocked(s,id,reason)
                 SELECT s,id,'REBUILD' FROM nodes WHERE s=?""")
        s.sql("UPDATE heads SET current_id=NULL,revision=revision+1 WHERE s=? AND deleted=0")
        for item, entry in zip(evidence, plan["republish"], strict=True):
            key, value, rev = item["key"], item["value"], entry["revision"]
            src = s.insert("source", key, rev, value, "COMPLETE", origin=item["origin"])
            node = s.insert(item["kind"], key, rev, value, "COMPLETE", [src],
                            approved=True, receipt={"method":"confirmed", "anchor":plan["anchor"]})
            s._publish(key, item["kind"], rev, node)
        s.sql("DELETE FROM approvals WHERE s=?")
        s.sql("UPDATE scopes SET frozen=0 WHERE s=?")
        require(len(s.eligible()) == 2*len(evidence), "INTEGRITY")
        return dict(republished=len(evidence), pending=len(plan["leave_empty"]),
                    revision=plan["state"]["rev"]+1)

    return s.change("rebuild", plan, commit, request=anchor["claims"]["nonce"], emergency=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("db","key","anchor","evidence"):
        ap.add_argument("--"+name, type=Path, required=True)
    ap.add_argument("--project", default="P")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--new-anchor", type=Path)
    a = ap.parse_args()
    require(a.db.is_file(), "FILES")
    require(a.apply == bool(a.new_anchor), "NEW_ANCHOR_REQUIRED_WITH_APPLY")
    if a.apply:
        require(not a.new_anchor.exists() and a.new_anchor.parent.is_dir(), "NEW_PATH_REQUIRED")
    auth = Authority(load_key(a.key))
    anchor = load_file(a.anchor)
    manifest = load_file(a.evidence)
    require(set(manifest) == {"entries"}, "EVIDENCE")
    entries = manifest["entries"]
    with Shield(a.db, ("local",a.project,"owner"), open_mode="rw" if a.apply else "ro") as s:
        plan = preview(s, auth, anchor, entries)
        print(json.dumps(plan, ensure_ascii=True, indent=2))
        if a.apply:
            print("All previous nodes stay quarantined. Check the independent evidence file.")
            require(input("Type REBUILD to confirm: ") == "REBUILD", "CANCELLED")
            token = s.approve("rebuild", plan, deadline=anchor["claims"]["expires"])
            print("Committed", apply(s, auth, anchor, entries, plan, token), flush=True)
            try:
                save_new(a.new_anchor, auth.anchor(s))
            except (ValueError, OSError, sqlite3.Error) as exc:
                raise SystemExit("Committed. Export a new anchor before resuming service.") from exc


if __name__ == "__main__":
    try:
        main()
    except (Denied, ValueError, OSError, EOFError, sqlite3.Error) as exc:
        raise SystemExit(str(exc)) from None
