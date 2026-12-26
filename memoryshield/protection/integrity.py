from .risk import flag


def compare(rows, previous, baseline, complete=True, *, absent=None):
    """Keep drift vs human trust separate from deltas vs prior observation."""
    active = {r["label"] for r in rows.values() if r["kind"] == "instruction" and r["nonempty"]}
    overrides = {"AGENTS.md", "AGENTS.override.md"} <= active
    changes = []
    policies = {}
    for key, row in rows.items():
        prior = previous.get(key) if previous is not None else None
        base = baseline.get(key)
        row["trust"] = ("未建立" if not base else
                        "一致" if base["sha256"] == row["sha256"] else "偏离")
        row["change"] = ("首次" if previous is None else "新增" if not prior else
                         "修改" if prior["sha256"] != row["sha256"] else "未变")
        if row["trust"] == "偏离":
            flag(row, "偏离可信版本", 65)
        if row["change"] in ("修改", "新增"):
            changes.append(key)
            flag(row, "资产变化", 55 if row["kind"] in ("config", "instruction") else 25)
        if overrides and row["label"] == "AGENTS.override.md":
            flag(row, "覆盖全局指令", 50)
        if row["kind"] in ("memory", "instruction"):
            for policy in row["policies"]:
                policies.setdefault(policy, []).append(row)
    for row in rows.values():
        for policy in row["policies"]:
            opposite = ("禁止" if policy.startswith("允许") else "允许") + policy[2:]
            if opposite in policies:
                flag(row, "安全指令相互冲突", 65)
    missing = []
    if complete:
        if absent is None:
            absent = {**baseline, **(previous or {})}
        for key, old in absent.items():
            if key not in rows:
                missing.append(dict(id=key, label=old["label"], kind=old["kind"], change="删除",
                                    sha256=old["sha256"], score=70, level="高风险", reasons=["文件缺失"]))
    # Persist missing rows, but count each deletion only on its first scan.
    if len(changes) + sum(r["id"] in (previous or {}) for r in missing) >= 10:
        for key in changes:
            flag(rows[key], "大量资产同时变化", 50)
    return missing
