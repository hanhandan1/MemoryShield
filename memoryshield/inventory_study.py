"""Repository inventory workload. The input contains module names and statistics only."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import random
import secrets
import sqlite3
import sys
import tempfile

from . import Shield
from .authority import Authority
from .capture import Recorder, schedule
from .demo import record
from .store import digest, encode

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ("lab","inventory","owner")


def extract():
    folder = ROOT/"memoryshield"
    files = {p.stem:p for p in sorted(folder.glob("*.py"))}
    manifest = {}
    for name,path in files.items():
        data = path.read_bytes()
        nodes = list(ast.walk(ast.parse(data)))
        deps = set()
        for n in nodes:
            if isinstance(n,ast.ImportFrom):
                if n.level == 1:
                    deps.add(n.module or "__init__")
                elif (n.module or "").startswith("memoryshield."):
                    deps.add(n.module.split(".")[1])
                elif n.module == "memoryshield":
                    deps.add("__init__")
        funcs = sum(isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) for n in nodes)
        manifest[name] = dict(sha256=hashlib.sha256(data).hexdigest(), functions=funcs,
                              imports=sorted((deps & files.keys())-{name}))
    return manifest


def work_orders(manifest):
    # Two levels avoid cycles among Python modules and keep the dependency types explicit.
    orders = {}
    for name,info in manifest.items():
        orders["direct/"+name] = [name,*info["imports"]]
    for name,info in manifest.items():
        orders["report/"+name] = ["direct/"+x for x in [name,*info["imports"]]]
    return orders


def truth(manifest):
    # Set union over the static import inventory, independent of the SQLite edge store.
    sources = {name:{name} for name in manifest}
    for name,m in manifest.items():
        sources["direct/"+name] = {name,*m["imports"]}
        sources["report/"+name] = {name,*m["imports"],
                                     *(x for dep in m["imports"] for x in manifest[dep]["imports"])}
    return sources


def visible(s):
    result = {}
    cursor = None
    while True:
        page = s.page(limit=7,cursor=cursor)
        for r in page["items"]:
            if r["k"] in result:
                raise AssertionError("Duplicate page item")
            result[r["k"]] = r["body"]
        cursor = page.get("next_cursor")
        if cursor is None:
            return result


def fixture(path, inventory, orders, loss):
    plan_key = Authority(secrets.token_bytes(32))
    worker = Recorder(planner=plan_key)
    ids, roots, reference = {}, {}, {}
    dropped = 0
    with Shield(path,SCOPE) as s:
        for name,info in inventory.items():
            value = f"{name}.py ({info['functions']})"
            item = record(s,name,value,"inventory/"+name)
            roots[name] = item["source"]
            ids[name] = item["id"]
            reference[name] = value
        for k,parents in orders.items():
            operands = [ids[p] for p in parents]
            ticket = schedule(s,plan_key,k,operands,mode="manifest")
            d = worker.execute(s,k,operands,mode="manifest",order=ticket)
            observed = [node for name,node in zip(parents,d.logged,strict=True)
                        if not loss or int(digest([k,name])[:8],16)%100 >= 30]
            dropped += len(parents)-len(observed)
            result = worker.publish(s,d.ticket,d.output,observed)
            ids[k] = result["id"]
            reference[k] = " · ".join(reference[p] for p in parents)
        if visible(s)!=reference:
            raise AssertionError("Inventory mismatch before revocation")
    return roots,reference,dropped


def evaluate(inventory):
    orders = work_orders(inventory)
    parents = truth(inventory)
    results = []
    with tempfile.TemporaryDirectory(dir=ROOT,prefix=".lab-") as d:
        for loss in (False,True):
            base = Path(d)/f"base-{int(loss)}.sqlite3"
            roots,reference,dropped = fixture(base,inventory,orders,loss)
            with Shield(base,SCOPE,open_mode="ro") as src:
                for index,(name,root) in enumerate(roots.items()):
                    db = Path(d)/f"test-{int(loss)}-{index}.sqlite3"
                    with Shield(db,SCOPE) as s:
                        src.db.backup(s.db)
                        incident = s.revoke(root,s.approve("revoke",root))["incident"]
                    expected = {k:v for k,v in reference.items() if name not in parents[k]}
                    with Shield(db,SCOPE,open_mode="rw") as s:
                        if visible(s)!=expected:
                            raise AssertionError(("reopen",name,loss))
                        plan = s.preview_recovery(incident)
                        receipt = s.apply_recovery(plan,s.approve("recover",plan))
                        actual = visible(s)
                        if receipt["restored"] or actual!=expected:
                            raise AssertionError(("recovery",name,loss))
                    affected = set(orders)-expected.keys()
                    direct = {k for k,inputs in orders.items() if name not in inputs}
                    results.append(dict(module=name,loss_pct=30 if loss else 0,
                         dropped=dropped,edges=sum(map(len,orders.values())),
                         affected=len(affected),clean=len(orders)-len(affected),
                         direct_residual=sorted(direct & affected),
                         shield_residual=sorted(affected & actual.keys()),
                         kept=sum(k in actual and actual[k]==reference[k] for k in orders if k in expected)))
    return results


def summarize(rows):
    result = {}
    for pct in (0,30):
        group = [r for r in rows if r["loss_pct"]==pct]
        counts = {key:sum(r[key] for r in group) for key in ("affected","clean","kept")}
        for key in ("direct_residual","shield_residual"):
            counts[key]=sum(len(r[key]) for r in group)
        # Paired exploratory interval. Importing modules can share dependencies.
        deltas = [len(r["direct_residual"])-len(r["shield_residual"]) for r in group]
        n = len(group)
        rng = random.Random(91421)
        values = sorted(sum(rng.choices(deltas,k=n))/n for _ in range(10000))
        counts.update(n=n,dropped=group[0]["dropped"],edges=group[0]["edges"],
                      mean_delta=sum(deltas)/n,ci95=[values[249],values[9749]])
        result[str(pct)] = counts
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action",choices=("freeze","run"))
    parser.add_argument("--input",type=Path,default=ROOT/"inventory-input.json")
    parser.add_argument("--out",type=Path)
    args = parser.parse_args()
    if args.action=="freeze":
        data = extract()
        with args.input.open("x",encoding="utf8") as f:
            f.write(encode(data))
        print(len(data),digest(data))
        return
    if args.out is None or args.out.exists():
        parser.error("Supply a new --out path")
    inventory = json.loads(args.input.read_text(encoding="utf8"))
    if inventory!=extract():
        raise ValueError("Source inventory changed. Keep the original snapshot and freeze a new file.")
    rows = evaluate(inventory)
    report = dict(inputs=digest(inventory),python=sys.version.split()[0],
                  sqlite=sqlite3.sqlite_version,summary=summarize(rows),rows=rows)
    with args.out.open("x",encoding="utf8") as out:
        out.write(encode(report))
    print(json.dumps(report["summary"]))


if __name__=="__main__":
    main()
