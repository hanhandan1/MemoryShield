"""File-backed synthetic benchmark. Times in milliseconds. No operator DB access."""
import argparse
import json
import math
from pathlib import Path
import sqlite3
import sys
import tempfile
from time import perf_counter_ns

from . import Shield
from .demo import record


def full_scan(s, query="", *, view="all", limit=100):
    """Original recall algorithm for paired comparison on valid test inputs."""
    with s.transaction():
        s.active()
        good = s.eligible()
        rows = []
        for h in s.sql("SELECT current_id FROM heads WHERE s=? ORDER BY k"):
            row = good.get(h[0])
            if row is None or view not in ("all", row["kind"]):
                continue
            if query.casefold() in (row["k"] + " " + row["body"]).casefold():
                rows.append({k:row[k] for k in ("id","k","body","kind","revision","coverage")})
                if len(rows) == limit:
                    break
        return {"rev":s.status()["rev"], "items":rows}


def check(value):
    if not value:
        raise RuntimeError("benchmark correctness check failed")


def trial(path, size, count, wal):
    timings = {}
    scope = ("lab","disk","tester")

    def measure(metric, fn, *args):
        start = perf_counter_ns()
        result = fn(*args)
        timings.setdefault(metric, []).append((perf_counter_ns()-start)/1e6)
        return result

    with Shield(path,scope,wal=wal) as s:
        journal = s.db.execute("PRAGMA journal_mode").fetchone()[0]
        check(journal == ("wal" if wal else "delete"))
        check(s.db.execute("PRAGMA synchronous").fetchone()[0] == 2)
        roots = []
        for i in range(size):
            k = f"item-{i:05d}"
            node = measure("write",record,s,k,"sample "+k,"manual/"+k)
            if i<count:
                roots.append(node["source"])
                record(s,k,"sample "+k,"verified/"+k,support=True)
        for i in range(count+3):
            for label,q in [("one",f"item-{(i*17)%size:05d}"),("miss","absent"),("all","")]:
                fns = [("before",full_scan,(s,q)),("after",s.recall,(q,))]
                if i%2:
                    fns.reverse()
                a,b = [measure(label+"_"+name,fn,*args) if i>=3 else fn(*args)
                       for name,fn,args in fns]
                check(a==b and len(a["items"])=={"one":1,"miss":0,"all":min(size,100)}[label])
        for i,root in enumerate(roots):
            key = f"item-{i:05d}"
            r = measure("revoke",s.revoke,root,s.approve("revoke",root))
            check(r["cleared"]==1 and not s.recall(key)["items"])
            plan = s.preview_recovery(r["incident"])
            t = measure("recover",s.apply_recovery,plan,s.approve("recover",plan))
            check(t["restored"]==1 and s.recall(key)["items"][0]["body"]=="sample "+key)
        live_bytes = sum(f.stat().st_size for f in path.parent.iterdir() if f.is_file())
    closed_bytes = path.stat().st_size
    with Shield(path,scope,wal=wal) as reopened:
        check(reopened.db.execute("PRAGMA integrity_check").fetchall()[0][0]=="ok")
        check(not reopened.db.execute("PRAGMA foreign_key_check").fetchone())
        check(len(reopened.recall(limit=1000)["items"])==size)
        check(reopened.status()["epoch"]==count)
    return dict(ms=timings, live_bytes=live_bytes, closed_db_bytes=closed_bytes)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out",type=Path, required=True)
    ap.add_argument("--wal",action="store_true")
    ap.add_argument("--size",type=int,default=200)
    ap.add_argument("--rounds",type=int,default=3)
    ap.add_argument("--count",type=int,default=24)
    args = ap.parse_args()
    if not 1<=args.count<=args.size<=1000 or args.rounds<1 or args.out.exists():
        ap.error("require 1 <= count <= size <= 1000, positive rounds and a new output file")
    results = []
    for _ in range(args.rounds):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1],prefix=".lab-") as d:
            results.append(trial(Path(d)/"bench.sqlite3",args.size,args.count,args.wal))
    summary = {}
    for name in results[0]["ms"]:
        times = sorted(v for r in results for v in r["ms"][name])
        summary[name] = {"n":len(times), **{f"p{p}":round(times[math.ceil(p*len(times)/100)-1],4)
                                          for p in (50,95)}}
    data = dict(python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                journal="wal" if args.wal else "delete",synchronous="FULL", size=args.size,
                count=args.count,summary_ms=summary,rounds=results)
    with args.out.open("x",encoding="utf8") as f:
        json.dump(data,f,indent=2)
    print(data["python"], data["sqlite"], data["journal"], json.dumps(summary))


if __name__ == "__main__":
    main()
