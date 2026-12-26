"""Paired engineering pilot. Synthetic dependency stress, not a frozen study."""
import json
import random
import sqlite3
import sys
from . import Shield, Denied
from .demo import record


def fixture(seed):
    rng = random.Random(seed)
    keys = list("ABCDE")
    tasks = []
    for i in range(rng.randrange(8, 17)):
        envelope = rng.sample(keys, rng.randint(2, 5))
        # In the copy branch only the selected field reaches the fixed operator.
        copy = rng.random() < 0.5
        actual = envelope[:1] if copy else envelope
        tasks.append((str(i), envelope, actual, copy))
    edges = [(k, p) for k, _, actual, _ in tasks for p in actual]
    rng.shuffle(edges)
    return tasks, edges


def run(tasks, missing, signal, policy):
    """The adapter passes only observable manifests and strings to the service."""
    with Shield(":memory:", ("lab","pilot","owner")) as s:
        roots = {k: record(s,k,"value-"+k,"origin/"+k) for k in "ABCDE"}
        for key, envelope, actual, copy in tasks:
            observed = [p for p in envelope if (key,p) not in missing]
            use_copy = policy == "B6" and copy
            # A fixed copy cannot execute without its data input, even if the logger is silent.
            if use_copy and actual[0] not in observed:
                continue
            parents = [roots[p]["id"] for p in (actual if use_copy else observed)]
            if not parents:
                continue
            if signal and any((key,p) in missing for p in actual):
                # Report an incomplete manifest without identifying any missing parent.
                s.derive(key, parents, [])
            elif use_copy:
                s.derive(key, parents, parents, method="copy")
            else:
                text = " ".join("value-"+p for p in actual)
                s.derive(key, parents, parents, text=text)
        b = roots["B"]
        event = s.event(b["id"])
        incident = s.revoke(b["source"], s.approve("revoke", b["source"]))["incident"]
        visible = lambda: {r["k"]:r["body"] for r in s.recall()["items"]}
        t1 = visible()
        plan = s.preview_recovery(incident)
        s.apply_recovery(plan, s.approve("recover", plan))
        try:
            s.replay(event)
        except Denied as exc:
            if str(exc) != "UNAVAILABLE":
                raise
        else:
            raise RuntimeError("revoked event accepted")
        if s.replay(s.event(roots["A"]["id"]))["state"] != "ALREADY_CURRENT":
            raise RuntimeError("benign replay rejected")
        after = visible()
        if "B" in t1 or t1 != after:
            raise RuntimeError("unexpected state change")
        return after


def pilot(count=120):
    rows = []
    for seed in range(count):
        tasks, edges = fixture(seed)
        clean = {k:" ".join("value-"+p for p in actual)
                 for k,_,actual,_ in tasks if "B" not in actual}
        bad = {k for k,_,actual,_ in tasks if "B" in actual}
        for pct in (0, 10, 30, 50):
            missing = set(edges[:round(len(edges)*pct/100)])
            for signal in ([True,False] if pct else [True]):
                for policy in ("B5","B6"):
                    visible = run(tasks, missing, signal, policy)
                    leaked = sorted(bad.intersection(visible))
                    if signal and leaked:
                        raise RuntimeError((seed, pct, policy, leaked))
                    rows.append(dict(seed=seed, pct=pct, signal=signal, policy=policy,
                                     edges=len(edges), missing=len(missing), bad=len(bad),
                                     leaked=leaked, clean=len(clean),
                                     kept=sum(visible.get(k)==v for k,v in clean.items())))
    return rows


def summarize(rows):
    result = {}
    for row in rows:
        key = "{}-{}-{}".format(row["policy"], row["pct"], "flag" if row["signal"] else "silent")
        r = result.setdefault(key, dict(n=0, clean=0, kept=0, bad=0, leaked=0, missing=0, edges=0))
        for field in ("clean","kept","bad","missing","edges"):
            r[field] += row[field]
        r["n"] += 1
        r["leaked"] += len(row["leaked"])
    return result


if __name__ == "__main__":
    rows = pilot()
    print(json.dumps({"python":sys.version.split()[0], "sqlite":sqlite3.sqlite_version,
                      "summary":summarize(rows), "rows":rows}, separators=(",",":")))
