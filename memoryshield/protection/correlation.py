"""Distinguish observed dependency edges from unverified text references."""
from collections import defaultdict, deque
from memoryshield.store import digest
from .risk import flag


def correlate(rows, revoked):
    revoked = set(revoked)
    by_id, hashes = defaultdict(list), {}
    children, parents, links = defaultdict(set), {}, []
    memories = [r for r in rows.values() if r["kind"] == "memory"]
    for r in rows.values():
        if r["sha256"] in revoked:
            flag(r, "已撤销内容仍存在", 85)
            r["trust"] = "已撤销"
    for r in memories:
        if "memory_id" in r:
            by_id[r["memory_id"]].append(r)
    for r in memories:
        if r.get("parent_id"):
            match = by_id.get(r["parent_id"], [])
            if len(match) != 1 or match[0] is r:
                flag(r, "引用缺失或不唯一", 45)
            else:
                parent = match[0]
                children[parent["id"]].add(r["id"])
                parents[r["id"]] = parent["id"]
                links.append(edge(parent, r, "声明引用 · 推测"))
        prior = hashes.setdefault(r["sha256"], r)
        if prior is not r and r["nonempty"]:
            links.append(edge(prior, r, "同摘要 · 推测"))
    queue = deque(r["id"] for r in memories if r["score"] >= 60)
    seen = set(queue)
    while queue:
        for child in children[queue.popleft()] - seen:
            flag(rows[child], "疑似继承上游风险", 60)
            seen.add(child)
            queue.append(child)
    _bind_upstream(rows, parents)
    return links


def review_digest(row):
    stable = sorted(set(row["reasons"]) - {"资产变化", "大量资产同时变化"})
    return digest([row["id"], row["sha256"], stable])


def _bind_upstream(rows, parents):
    """Bind reviews to declared ancestors, excluding same-content hints.

    Each record has at most one declared parent. Resolve chains iteratively
    so depth is bounded by discovery, not the interpreter's recursion limit.
    """
    for row in rows.values():
        row["evidence"] = review_digest(row)
    resolved = set()
    for child in parents:
        if child in resolved:
            continue
        path, positions = [], {}
        while child in parents and child not in resolved:
            if child in positions:
                # All members depend on the same cycle, regardless of visit order.
                start = positions[child]
                cycle = path[start:]
                fingerprint = digest(sorted(rows[k]["evidence"] for k in cycle))
                for key in cycle:
                    flag(rows[key], "声明引用成环", 45)
                    rows[key]["evidence"] = digest([rows[key]["evidence"], fingerprint])
                resolved.update(cycle)
                del path[start:]
                break
            positions[child] = len(path)
            path.append(child)
            child = parents[child]
        for key in reversed(path):
            rows[key]["evidence"] = digest([rows[key]["evidence"], rows[parents[key]]["evidence"]])
            resolved.add(key)


def edge(parent, child, evidence):
    a, b = parent.get("session_id_hash"), child.get("session_id_hash")
    return dict(parent=parent["id"], child=child["id"], evidence=evidence,
                cross_session=(a != b if a is not None and b is not None else None))


def shield_evidence(shield, root, sessions):
    """Inspect a V2 Shield through its trusted Python interface, never a web-supplied DB path."""
    with shield.transaction():
        nodes, parents = shield.graph()
        affected = shield._closure([root])
        good = shield.eligible()
        links = []
        for key, refs in parents.items():
            for ref in refs:
                if ref in affected:
                    a, b = sessions.get(ref), sessions.get(key)
                    links.append(dict(parent=digest(ref), child=digest(key), evidence="V2 依赖记录",
                                      cross_session=(a != b if a is not None and b is not None else None)))
        independent = []
        for key in affected:
            node = nodes[key]
            if node["kind"] != "fact":
                continue
            if any(other not in affected and r["kind"] == "fact" and r["k"] == node["k"]
                   and r["revision"] == node["revision"] and r["body"] == node["body"]
                   for other, r in good.items()):
                independent.append(digest(key))
        return dict(source=digest(root), links=links, affected=sorted(map(digest, affected)),
                    eligible=sorted(map(digest, affected & good.keys())), independent=sorted(independent))
