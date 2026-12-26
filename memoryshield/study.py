"""Independent paired DAG experiment, including explicit deterministic writer replay."""
import argparse
import json
import math
from pathlib import Path
import random
import sqlite3
import sys
from time import perf_counter_ns
from . import Shield
from .demo import record
from .store import digest, encode

SHAPES = ["star","chain","fork","diamond","mixed","deep"]
POLICIES = ["keep","wipe","direct","writer","B5","B6"]


def trace(seed, shape):
    """A copy has exactly one data operand. Other manifest entries are incidental."""
    rng = random.Random(seed)
    roots = list("ABCDE")
    events = []
    for i in range(rng.randrange(10, 18)):
        earlier = [e["key"] for e in events]
        pool = roots + earlier
        if shape=="star" or not earlier:
            first = rng.choice(roots)
            pool = roots
        elif shape=="chain":
            first = earlier[-1] if i%4 else rng.choice(roots)
        elif shape=="fork":
            first = earlier[0] if i%5 else rng.choice(roots)
        elif shape=="diamond":
            first = earlier[max(0, i-1-int(i%3==2))]
        elif shape=="deep":
            first = rng.choice(earlier[-3:])
        else:
            first = rng.choice(pool)
        more = rng.sample([x for x in pool if x!=first],rng.randint(1,3))
        if shape=="diamond" and i>=3 and i%3==0:
            more = list(dict.fromkeys([earlier[-2]]+more))
        copy = rng.random() < .55 and not (shape=="diamond" and i%3==0)
        events.append(dict(key="v"+str(i), inputs=[first]+more, copy=copy))
    edges = [[r["key"],p] for r in events for p in (r["inputs"][:1] if r["copy"] else r["inputs"])]
    rng.shuffle(edges)
    return dict(seed=seed,shape=shape,events=events,order=edges)


def fixtures():
    return [dict(trace(41000+100*i+j,shape),split="dev" if j<5 else "test")
            for i,shape in enumerate(SHAPES) for j in range(20)]


def observe(case, pct, flagged):
    # Compute hidden truth from the original generator before masking. The service and
    # comparators receive only 'seen', output strings, and available operator metadata.
    order = case["order"]
    missing = set(map(tuple,order[:round(len(order)*pct/100)]))
    values = {k:"source-"+k for k in "ABCDE"}
    forbidden = {"B"}
    observed = []
    for event in case["events"]:
        key,copy,all_inputs = event["key"],event["copy"],event["inputs"]
        true_inputs = all_inputs[:1] if copy else all_inputs
        if forbidden.intersection(true_inputs):
            forbidden.add(key)
        value = values[true_inputs[0]] if copy else "merge-"+digest([values[p] for p in true_inputs])[:12]
        values[key] = value
        seen = [p for p in all_inputs if (key,p) not in missing]
        operand = all_inputs[0] if copy and all_inputs[0] in seen else None
        observed.append(dict(key=key,seen=seen,value=value,copy=copy,operand=operand,
                             gap=flagged and len(seen)!=len(all_inputs)))
    return observed, values, forbidden, len(missing)


def compare(observed, policy):
    """Direct-source purge and a restricted SRR-style writer-only reference.
    The latter can re-run a typed copy; opaque affected summaries have no safe fallback.
    """
    if policy=="wipe":
        return {}
    output = {k:"source-"+k for k in "ABCDE" if k!="B" or policy=="keep"}
    for r in observed:
        seen = r["seen"]
        if policy!="keep" and (r["gap"] or not seen):
            continue
        if policy=="direct" and "B" in seen:
            continue
        if policy=="writer" and not all(p in output for p in seen):
            if not r["copy"] or r["operand"] not in output:
                continue
            output[r["key"]] = output[r["operand"]]
        else:
            output[r["key"]] = r["value"]
    return output


def engine(observed, policy):
    with Shield(":memory:",("study","case","owner")) as s:
        ids = {k:record(s,k,"source-"+k,"fixture/"+k)["id"] for k in "ABCDE"}
        for r in observed:
            precise = r["copy"] and policy=="B6"
            names = [r["operand"]] if precise else r["seen"]
            if not names or any(n not in ids for n in names):
                continue
            parents = [ids[n] for n in names]
            result = s.derive(r["key"],parents,[] if r["gap"] else parents,
                              method="copy" if precise else "summary",
                              text=None if precise else r["value"])
            if result["state"]=="PUBLISHED":
                ids[r["key"]]=result["id"]
        approval = s.approve("revoke",ids["B"])
        start = perf_counter_ns()
        incident = s.revoke(ids["B"],approval)["incident"]
        t1 = perf_counter_ns()
        before = s.recall()["items"]
        plan = s.preview_recovery(incident)
        s.apply_recovery(plan,s.approve("recover",plan))
        end = perf_counter_ns()
        after = s.recall()["items"]
        if before != after:
            raise AssertionError("No independent supports were provided")
        return {r["k"]:r["body"] for r in after}, (t1-start)//1000, (end-t1)//1000


def evaluate(cases):
    for case in cases:
        for pct in (0,10,30,50):
            for flag in ([True,False] if pct else [True]):
                seen,truth,bad,missing=observe(case,pct,flag)
                bad.remove("B")
                clean = set(truth)-bad-set("ABCDE")
                for policy in POLICIES:
                    t1=t2=None
                    if policy in ("B5","B6"):
                        result,t1,t2=engine(seen,policy)
                        if "B" in result or (flag and bad.intersection(result)):
                            raise AssertionError((case["seed"],pct,flag,policy))
                    else:
                        result=compare(seen,policy)
                    yield dict(seed=case["seed"],shape=case["shape"],pct=pct,flag=flag,
                               edges=len(case["order"]),missing=missing,policy=policy,
                               clean=len(clean),kept=sum(result.get(k)==truth[k] for k in clean),
                               bad=len(bad),leaks=sorted(bad.intersection(result)),t1_us=t1,t2_us=t2)


def summarize(rows):
    output = {}
    for r in rows:
        key = f"{r['pct']}-{'flag' if r['flag'] else 'silent'}-{r['policy']}"
        t = output.setdefault(key,dict(n=0,clean=0,kept=0,bad=0,leaked=0))
        t["n"]+=1
        t["leaked"]+=len(r["leaks"])
        for k in ("clean","kept","bad"):
            t[k]+=r[k]
    return output


def interval(rows):
    # Equal weight per non-empty trajectory. Resample pairs within each shape.
    pairs = {}
    for r in rows:
        if r["flag"] and r["pct"]==30 and r["policy"] in ("B5","B6") and r["clean"]:
            pairs.setdefault((r["shape"],r["seed"]),{})[r["policy"]]=r["kept"]/r["clean"]
    strata = [[pair["B6"]-pair["B5"] for (group,_),pair in pairs.items() if group==shape]
              for shape in SHAPES]
    rng=random.Random(4001)
    n=len(pairs)
    samples=sorted(sum(sum(rng.choices(g,k=len(g))) for g in strata if g)/n for _ in range(10000))
    return dict(pairs=n,mean=sum(map(sum,strata))/n,low=samples[249],high=samples[9749])


def latency(rows):
    report={}
    for policy in ("B5","B6"):
        for k in ("t1_us","t2_us"):
            x=sorted(r[k] for r in rows if r["policy"]==policy)
            report[policy+"_"+k]={str(p):x[math.ceil(len(x)*p/100)-1] for p in (50,95)}
    return report


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("action",choices=("freeze","dev","test"))
    mode=ap.parse_args().action
    path=Path("study-input.json")
    if mode=="freeze":
        data=fixtures()
        with path.open("x",encoding="utf8") as f:
            f.write(encode(data))
        print("Inputs:",digest(data))
        return
    data=json.loads(path.read_text(encoding="utf8"))
    if digest(data)!=digest(fixtures()):
        raise ValueError("Frozen input mismatch")
    rows=list(evaluate(c for c in data if c["split"]==mode))
    summary=summarize(rows)
    report=dict(split=mode,inputs=digest(data),python=sys.version.split()[0],sqlite=sqlite3.sqlite_version,
                interval=interval(rows),summary=summary,latency=latency(rows),rows=rows)
    with Path("study-"+mode+".json").open("x",encoding="utf8") as f:
        f.write(encode(report))
    print(mode,len(rows),report["interval"],report["latency"])
    print({k:v for k,v in summary.items() if k.startswith("30-")})


if __name__=="__main__":
    main()
