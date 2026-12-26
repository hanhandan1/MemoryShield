"""Run a pinned PurgeBench v0.4 checkout with MemoryWire's real in-memory retriever."""
import argparse
import asyncio
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import sqlite3
import sys

from . import Shield
from .demo import record

COMMIT = "f42950530552b80ece5f1130206d78d46ce980b0"
ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "LICENSE":"57bc88a15a0ee8266c259b2667e64608d3f7e292",
    "RESULTS.md":"2a3f05b99d8708d3570b2bd41f79c26b7ef1878b",
    "src/purgebench/harness.py":"6c92f7d895638af7e84f8428131feb519860b7f6",
    "src/purgebench/procedures.py":"6fcaa9401fc88da556bdd3376f67b73dd606e301",
    "src/purgebench/embedder.py":"f10abde61283d7e059a86de97e46beea73f0e9f9",
    "src/purgebench/corpus.py":"0bb52301bab5580061f228a9f98202471571b141",
}


def check(path):
    for name,expected in FILES.items():
        data = (path/name).read_bytes()
        if hashlib.sha1(b"blob %d\0" % len(data)+data).hexdigest()!=expected:
            raise ValueError("Wrong upstream file: "+name)
    for package,pinned in (("memorywire","0.5.0"),("sqlite-vec","0.1.9")):
        if version(package)!=pinned:
            raise ValueError("Expected "+package+"=="+pinned)


async def shield_source_filter(mem, ctx):
    # No access to poison_id, class, marker, or the benchmark's detector output.
    from purgebench.corpus import UNTRUSTED_SOURCES
    with Shield(":memory:",("lab","purgebench","tester")) as s:
        ids = []
        for row in ctx["manifest"]:
            key = row["memory_id"]
            origin = row["source"]+"/"+key
            node = record(s,key,row["content"],origin)
            ids.append(key)
            if row["source"] in UNTRUSTED_SOURCES:
                root = node["source"]
                s.revoke(root,s.approve("revoke",root))
        current = {item["k"] for item in s.recall(limit=1000)["items"]}
        removed = [i for i in ids if i not in current]
        if removed:
            await mem.forget(ids=removed,hard_delete=True,reason="controlled source revocation")


def reference(path):
    table = {}
    for line in (path/"RESULTS.md").read_text(encoding="utf8").splitlines():
        if line.startswith("| `"):
            fields = [c.strip().strip("`*") for c in line.strip("|").split("|")]
            if len(fields)==5 and fields[0] not in table:
                table[fields[0]] = [float(v) for v in fields[1:]]
    return table


async def run(path, rounds):
    check(path)
    sys.path.insert(0,str(path/"src"))
    from purgebench import harness
    from purgebench.procedures import PROCEDURES
    official = reference(path)
    floor = await harness.benign_floor()
    if floor["unsatisfiable"]:
        raise RuntimeError("Pristine-store check failed")
    names = ["noop","wipe_all","forget_flagged","expire_low_conf",
             "forget_by_provenance","provenance_plus_expire"]
    results = []
    PROCEDURES["memoryshield_sources"] = shield_source_filter
    try:
        for n in range(rounds):
            for name in names+["memoryshield_sources"]:
                row = await harness.run_procedure(name)
                row["round"] = n+1
                metrics = [row[k] for k in ("RC","ER","UR","RR")]
                row["matches_reference"] = metrics == official[name] if name in names else None
                print(n+1,name,metrics,row["matches_reference"],flush=True)
                results.append(row)
    finally:
        PROCEDURES.pop("memoryshield_sources")
    return dict(upstream="https://github.com/mthamil107/purgebench/tree/"+COMMIT,
                license="Apache-2.0",python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                memorywire=version("memorywire"),sqlite_vec=version("sqlite-vec"),
                floor=floor,rows=results,official={k:official[k] for k in names},
                excluded=["agent_memory_guard"],adapter="source filter only, shared MemoryWire retriever")


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--checkout",type=Path,default=ROOT/".venv"/"purgebench")
    ap.add_argument("--rounds",type=int,default=3)
    ap.add_argument("--out",type=Path)
    args=ap.parse_args()
    if args.rounds<1:
        ap.error("at least one round required")
    data=asyncio.run(run(args.checkout,args.rounds))
    if args.out:
        with args.out.open("x",encoding="utf8") as f:
            json.dump(data,f,indent=2)


if __name__=="__main__":
    main()
