"""Paired post-capture log loss experiment on the frozen multi-level test graphs."""
import argparse
import json
from pathlib import Path

from . import Shield
from .capture import Recorder
from .demo import record
from .store import digest, encode
from .study import engine, observe

FROZEN = "db2ee9df173622660e2de53f95531eaa7506f6176eea817efa6e825bc6c08a3f"


def run(events, drops, mode):
    """Execute a real transform first. Only the transport is allowed to drop logged edges."""
    recorder = Recorder()
    gaps = skipped = 0
    with Shield(":memory:", ("study","sealed","owner")) as s:
        ids = {k:record(s,k,"source-"+k,"fixture/"+k)["id"] for k in "ABCDE"}
        for event in events:
            key = event["key"]
            args = event["inputs"][:1] if event["copy"] else event["inputs"]
            if any(p not in ids for p in args):
                skipped += 1
                continue
            delivery = recorder.execute(s,key,[ids[p] for p in args],mode=mode,
                                        operator="copy" if event["copy"] else "merge")
            logged = [i for p,i in zip(args,delivery.logged) if (key,p) not in drops]
            gaps += int(len(logged) != len(delivery.logged))
            result = recorder.publish(s,delivery.ticket,delivery.output,logged)
            if result["state"] == "PUBLISHED":
                ids[key] = result["id"]
        incident = s.revoke(ids["B"],s.approve("revoke",ids["B"]))["incident"]
        before = s.recall()["items"]
        plan = s.preview_recovery(incident)
        s.apply_recovery(plan,s.approve("recover",plan))
        after = s.recall()["items"]
        if before != after or any(r["k"]=="B" for r in after):
            raise AssertionError("Unexpected recovery")
        return {r["k"]:r["body"] for r in after}, gaps, skipped


def evaluate(cases, previous):
    prior = {(r["seed"],r["pct"]):r for r in previous["rows"]
             if r["policy"]=="B6" and (not r["flag"] or not r["pct"])}
    for case in cases:
        if case["split"] != "test":
            continue
        for pct in (0,10,30,50):
            drops = set(map(tuple,case["order"][:round(len(case["order"])*pct/100)]))
            seen,truth,bad,_ = observe(case,pct,False)
            bad.discard("B")
            clean = set(truth)-bad-set("ABCDE")
            original = prior[case["seed"],pct]
            def score(visible):
                return dict(leaks=sorted(bad.intersection(visible)),
                            kept=sum(visible.get(k)==truth[k] for k in clean))
            old = score(engine(seen,"B6")[0])
            if any(old[k]!=original[k] for k in old):
                raise AssertionError(("baseline changed",case["seed"],pct))
            row = dict(seed=case["seed"],shape=case["shape"],pct=pct,
                       clean=len(clean),bad=len(bad),baseline=old)
            for mode in ("digest","manifest"):
                visible,gaps,skipped = run(case["events"],drops,mode)
                row[mode] = dict(score(visible),gaps=gaps,skipped=skipped)
                if row[mode]["leaks"]:
                    raise AssertionError(("unsafe output",case["seed"],pct,mode))
            yield row


def summarize(rows):
    summary = {}
    for pct in (0,10,30,50):
        subset = [r for r in rows if r["pct"]==pct]
        sums = {k:sum(r[k] for r in subset) for k in ("clean","bad")}
        for mode in ("baseline","digest","manifest"):
            sums[mode] = dict(kept=sum(r[mode]["kept"] for r in subset),
                              leaked=sum(len(r[mode]["leaks"]) for r in subset),
                              cases_with_leaks=sum(bool(r[mode]["leaks"]) for r in subset))
        summary[str(pct)] = sums
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out",type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    cases = json.loads((root/"study-input.json").read_text(encoding="utf8"))
    previous = json.loads((root/"study-test.json").read_text(encoding="utf8"))
    if not digest(cases)==previous["inputs"]==FROZEN:
        raise ValueError("Input mismatch")
    rows = list(evaluate(cases,previous))
    report = dict(inputs=FROZEN,loss_stage="after delivery, before edge persistence",
                  summary=summarize(rows),rows=rows)
    if args.out:
        with args.out.open("x",encoding="utf8") as f:
            f.write(encode(report))
    print(json.dumps(report["summary"],indent=2))


if __name__=="__main__":
    main()
