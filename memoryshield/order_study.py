"""Pre-execution loss. Compare independent and jointly truncated orders on the same graphs."""
import argparse
import json
from pathlib import Path
import secrets
import sqlite3
import sys

from . import Denied, Shield
from .authority import Authority
from .capture import Recorder, schedule
from .capture_study import FROZEN
from .demo import record
from .store import digest, encode
from .study import observe


def run(events, missing, shared):
    planner = Authority(secrets.token_bytes(32))
    recorder = Recorder(planner=planner)
    omitted, rejected, skipped, empty = [], [], [], []
    with Shield(":memory:", ("lab","orders","owner")) as s:
        ids = {k:record(s,k,"source-"+k,"input/"+k)["id"] for k in "ABCDE"}
        for event in events:
            k = event["key"]
            args = event["inputs"][:1] if event["copy"] else event["inputs"]
            if any(p not in ids for p in args):
                skipped.append(k)
                continue
            expected = [ids[p] for p in args]
            actual = [ids[p] for p in args if (k,p) not in missing]
            if not actual:
                empty.append(k)
                continue
            op = "copy" if event["copy"] else "merge"
            order = schedule(s,planner,k,actual if shared else expected,operator=op)
            try:
                result = recorder.run(s,k,actual,operator=op,order=order)
            except Denied as exc:
                if str(exc)!="ORDER_MISMATCH" or shared or actual==expected:
                    raise
                rejected.append(k)
                continue
            if result["state"]!="PUBLISHED":
                raise RuntimeError("Unexpected quarantine")
            if actual!=expected:
                omitted.append(k)
            ids[k] = result["id"]
        s.revoke(ids["B"],s.approve("revoke",ids["B"]))
        visible = {r["k"]:r["body"] for r in s.recall()["items"]}
        if "B" in visible:
            raise AssertionError("Root still visible")
        return visible,dict(published_with_omissions=omitted, rejected=rejected,
                            no_operands=empty, upstream_unavailable=skipped)


def evaluate(cases):
    if digest(cases)!=FROZEN:
        raise ValueError("Input mismatch")
    for case in cases:
        if case["split"]!="test":
            continue
        for pct in (0,10,30,50):
            _, truth, affected, count = observe(case,pct,False)
            clean = set(truth)-affected-set("ABCDE")
            affected.discard("B")
            missing = set(map(tuple,case["order"][:count]))
            row = dict(seed=case["seed"],pct=pct,clean=len(clean),affected=len(affected))
            for mode in ("independent","shared"):
                visible,stats = run(case["events"],missing,mode=="shared")
                wrong = sorted(k for k in visible if visible[k]!=truth[k])
                residual = sorted(affected.intersection(visible))
                kept = sum(visible.get(k)==truth[k] for k in clean)
                if mode=="independent" and (stats["published_with_omissions"] or wrong or residual):
                    raise AssertionError((case["seed"],pct))
                if not pct and (kept!=len(clean) or wrong or residual):
                    raise AssertionError("Clean run mismatch")
                row[mode] = dict(**stats,kept=kept,wrong_values=wrong,residual_keys=residual)
            yield row


def summarize(rows):
    result = {}
    for pct in (0,10,30,50):
        subset = [r for r in rows if r["pct"]==pct]
        totals = {k:sum(r[k] for r in subset) for k in ("clean","affected")}
        for mode in ("independent","shared"):
            totals[mode] = {k:sum(len(r[mode][k]) for r in subset)
                            for k in ("published_with_omissions","rejected","no_operands",
                                      "upstream_unavailable","wrong_values","residual_keys")}
            totals[mode]["kept"] = sum(r[mode]["kept"] for r in subset)
        result[str(pct)] = totals
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out",type=Path,required=True)
    args = parser.parse_args()
    path = Path(__file__).resolve().parents[1]/"study-input.json"
    rows = list(evaluate(json.loads(path.read_text(encoding="utf8"))))
    data = dict(inputs=FROZEN, python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                loss_stage="before execution", summary=summarize(rows),rows=rows)
    with args.out.open("x",encoding="utf8") as f:
        f.write(encode(data))
    print(json.dumps(data["summary"]))


if __name__=="__main__":
    main()
