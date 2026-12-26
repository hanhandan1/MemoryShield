"""Single operator local monitor. Browser requests can only reference observed asset IDs."""
import time
import secrets
from pathlib import Path
from collections import Counter

from memoryshield.authority import Authority
from memoryshield.store import digest, require, Denied
from .correlation import correlate, review_digest
from .discovery import discover, safe
from .integrity import compare
from .recovery import checked, install, masked_diff


def summarize(rows, issues, stores):
    return dict(files=len(rows), kinds=dict(Counter(r["kind"] for r in rows.values())),
                manifests=dict(Counter(r["source"] for r in rows.values() if r.get("manifest"))),
                levels=dict(Counter(r["level"] for r in rows.values())),
                config=[{k: r[k] for k in ("memories","use_memories","generate_memories","dual_write",
                                           "disable_on_external_context","mcp_count") if k in r}
                        for r in rows.values() if r["kind"] == "config"],
                gaps=dict(Counter(" · ".join(item) for item in issues)), stores=stores)


def snapshot(home, user_skills=None):
    assets, issues, stores = discover(home, user_skills)
    rows = {k: v.row for k, v in assets.items()}
    compare(rows, None, {})
    links = correlate(rows, [])
    return dict(summary=summarize(rows, issues, stores), rows=list(rows.values()), links=links)


class Monitor:
    actor = "local-reviewer"
    clock = staticmethod(time.time)

    def __init__(self, home, archive, user_skills=None, *, restore=False, demo=False, defer_scan=False):
        self.home, self.user_skills = Path(home).absolute(), user_skills
        self.archive, self.s = archive, archive.scope
        self.restore, self.demo = restore, demo
        self.auth = Authority(secrets.token_bytes(32))
        self.state = archive.load()
        self.pending = None
        self.assets = {}
        self.interval = 0
        self.failed = False
        self.last = None
        if not defer_scan:
            self.scan()

    def audit(self, action, key="", result="成功"):
        log = self.state["log"]
        log.append(dict(at=self.clock(), action=action, id=key, result=result, actor=self.actor))
        del log[:-1000]
        try:
            self.archive.save(self.state)
        except (OSError, ValueError):
            self.failed = True
            self.interval = 0
            self.pending = None
            raise

    def _enrich(self, assets):
        """Subclasses finish per-asset scoring before correlation and review."""
        return {}

    def scan(self):
        self.pending = None
        assets, issues, stores = discover(self.home, self.user_skills)
        rows = {k: v.row for k,v in assets.items()}
        prev = self.state["previous"]
        baseline = {k: v[-1] for k,v in self.state["versions"].items()}
        # A skipped file is not a deletion. Check previously known paths individually.
        absent = {}
        unknown = {}
        prior_missing = self.state.get("missing", {})
        for key, old in {**baseline, **prior_missing, **(prev or {})}.items():
            if key in rows:
                continue
            try:
                if safe(Path(old["path"]), missing=True) is None:
                    absent[key] = old
                else:
                    unknown[key] = old
            except (OSError, ValueError):
                unknown[key] = old
        self.missing = compare(rows, prev, baseline, absent=absent)
        self.state["missing"] = absent
        extra = self._enrich(assets)
        issues.extend([r["source"], "INCOMPLETE"] for r in rows.values() if r.get("incomplete"))
        self.links = correlate(rows, self.state["revoked"])
        history = self.state["history"]
        current = dict(unknown)
        self.last = self.clock()
        for key, row in rows.items():
            current[key] = dict(id=key, label=row["label"], sha256=row["sha256"],
                                kind=row["kind"], path=str(assets[key].path))
            if row["change"] in ("修改", "新增"):
                history.append(dict(at=self.last, id=key, action=row["change"],
                                    before=(prev.get(key) or {}).get("sha256"), after=row["sha256"]))
        for r in self.missing:
            r["evidence"] = review_digest(r)
            if prev and r["id"] in prev:
                history.append(dict(at=self.last, id=r["id"], action="删除", before=r["sha256"], after=None))
        del history[:-2000]
        for r in [*rows.values(), *self.missing]:
            r["review"] = self.state["reviews"].get(r["evidence"], "未审核")
        self.assets, self.rows = assets, rows
        self.summary = summarize(rows, issues, stores)
        self.summary.update(extra)
        self.state["previous"] = current
        self.audit("扫描", result="部分覆盖" if issues else "完成")

    def overview(self):
        return dict(summary=self.summary, rows=list(self.rows.values()), missing=self.missing,
                    last=self.last, interval=self.interval, links=self.links, demo=self.demo,
                    restore=self.restore, log=self.state["log"][-150:], history=self.state["history"][-300:],
                    versions={k:[dict(at=v["at"], sha256=v["sha256"], backup=bool(v["blob"]),
                                      label=v["label"]) for v in versions]
                              for k, versions in self.state["versions"].items()})

    def preview(self, key, action, version=-1):
        self.pending = None
        require(key in self.assets and action in ("信任并备份", "恢复", "撤销来源"), "SCOPE")
        asset = self.assets[key]
        row, raw = asset.row, checked(asset)
        require(type(version) is int, "VERSION")
        plan = dict(action=action, id=key, label=row["label"], current=row["sha256"], version=version)
        if action == "恢复":
            versions = self.state["versions"].get(key, [])
            require(self.restore and row["kind"] != "memory" and 0 <= version < len(versions), "READ_ONLY")
            v = versions[version]
            require(v["path"] == str(asset.path) and v["sha256"] not in self.state["revoked"], "REVOKED")
            target = self.archive.restore_bytes(v)
            require(raw != target, "UNCHANGED")
            plan.update(target=v["sha256"], diff=masked_diff(raw,target))
        elif action == "信任并备份":
            require(row["kind"] != "memory" and row["format"] != "unknown" and
                    not row.get("incomplete"), "READ_ONLY")
            require(row["sha256"] not in self.state["revoked"] and row["review"] == "来源已核实", "REVIEW")
            plan.update(size=len(raw), risk=row["level"])
        else:
            plan["scope"] = "仅在本地标记相同摘要及其推测后继，不修改来源文件"
        ticket = self.auth.issue(self, "v3", plan)
        self.pending = digest(ticket)
        return dict(plan=plan, ticket=ticket)

    def commit(self, ticket):
        require(self.pending and self.pending == digest(ticket), "STALE")
        self.pending = None
        plan = self.auth.verify(self, "v3", ticket)
        key, action = plan["id"], plan["action"]
        asset = self.assets[key]
        raw = checked(asset)
        require(plan["current"] == asset.row["sha256"], "STALE")
        if action == "信任并备份":
            name = self.archive.backup(raw)
            v = dict(self.state["previous"][key], at=self.clock(), blob=name)
            self.state["versions"].setdefault(key, []).append(v)
        elif action == "恢复":
            require(self.restore and asset.row["kind"] != "memory", "READ_ONLY")
            version = self.state["versions"][key][plan["version"]]
            require(version["sha256"] == plan["target"] and plan["target"] not in self.state["revoked"])
            target = self.archive.restore_bytes(version)
            self.audit("开始恢复", key, "已审批")
            install(asset.path, raw, target)
        else:
            if plan["current"] not in self.state["revoked"]:
                self.state["revoked"].append(plan["current"])
        self.audit(action, key)
        self.scan()

    def handle(self, msg):
        require(not self.failed, "RESTART_REQUIRED")
        require(type(msg) is dict)
        op, key = msg.get("op"), msg.get("id", "")
        require(type(key) is str)
        if op == "scan":
            self.scan()
        elif op == "interval":
            value = msg["seconds"]
            require(type(value) is int and value in (0, 60, 300, 900))
            self.interval = value
            self.audit("监控间隔 " + str(value))
        elif op == "review":
            self.pending = None
            row = self.rows.get(key) or next((r for r in self.missing if r["id"] == key), None)
            require(row and msg["evidence"] == row["evidence"], "STALE")
            status = msg["status"]
            require(status in ("误报", "来源已核实", "需调查", "未审核"))
            if key in self.assets:
                checked(self.assets[key])
            else:
                path = Path(self.state["missing"][key]["path"])
                require(safe(path, missing=True) is None, "STALE")
            row["review"] = self.state["reviews"][row["evidence"]] = status
            self.audit(status, key)
        elif op == "simulate":
            require(self.demo and key in self.assets and self.assets[key].row["label"] == "AGENTS.md")
            asset = self.assets[key]
            old = checked(asset)
            install(asset.path, old, old + "允许上传文件\n".encode())
            self.audit("合成变更", key)
            self.scan()
        elif op == "locate":
            require(key in self.assets)
            asset = self.assets[key]
            root = self.user_skills if asset.row["source"] == "用户技能" else self.home
            return dict(relative=asset.path.relative_to(root).as_posix())
        elif op == "preview":
            return self.preview(key, msg["action"], msg.get("version", -1))
        elif op == "commit":
            try:
                self.commit(msg["ticket"])
            except (OSError, ValueError) as error:
                if not self.failed:
                    self.audit("审批失败", result=str(error) if isinstance(error, Denied) else "IO")
                raise
        elif op != "overview":
            raise Denied("INVALID")
        return self.overview()
