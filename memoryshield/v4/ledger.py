"""Agent-scoped append-only field lineage. Only local operators may approve plans."""
from contextlib import contextmanager
from collections import defaultdict
from graphlib import TopologicalSorter
import json
import secrets
import sqlite3
import time
import unicodedata

from memoryshield.authority import Authority
from memoryshield.store import Denied, digest, encode, require, valid, uid
from .policy import canonical, decide, meaning, subject, split, THRESHOLDS, TRUST

SCHEMA = """
CREATE TABLE IF NOT EXISTS fields(
 id INTEGER PRIMARY KEY, agent TEXT, batch TEXT, session TEXT, source TEXT, family TEXT,
 trust TEXT, name TEXT, value TEXT, kind TEXT, score INTEGER, reasons TEXT, state TEXT,
 op TEXT, parents TEXT, created REAL);
CREATE INDEX IF NOT EXISTS lookup ON fields(agent,name,state);
CREATE INDEX IF NOT EXISTS active_fields ON fields(agent,id) WHERE state='active';
CREATE TABLE IF NOT EXISTS events(
 seq INTEGER PRIMARY KEY, agent TEXT, at REAL, action TEXT, item INTEGER, info TEXT);
CREATE INDEX IF NOT EXISTS agent_events ON events(agent,seq);
CREATE TABLE IF NOT EXISTS sources(
 agent TEXT, source TEXT, family TEXT, trust TEXT, PRIMARY KEY(agent,source));
CREATE TABLE IF NOT EXISTS settings(agent TEXT PRIMARY KEY, threshold INTEGER);
CREATE TABLE IF NOT EXISTS model_policy(agent TEXT PRIMARY KEY, enabled INTEGER);
CREATE TABLE IF NOT EXISTS recovery_steps(
 agent TEXT NOT NULL, plan_id TEXT NOT NULL, event_seq INTEGER NOT NULL,
 root INTEGER NOT NULL, evidence INTEGER NOT NULL, old INTEGER NOT NULL, new INTEGER,
 status TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(agent,plan_id,old));
CREATE UNIQUE INDEX IF NOT EXISTS replacement ON recovery_steps(agent,old) WHERE new IS NOT NULL;
CREATE INDEX IF NOT EXISTS trace ON recovery_steps(agent,new);
"""


def family_id(label):
    """Stable comparison key for new registrations and unchanged V4.0 rows."""
    return canonical("".join(c for c in label if unicodedata.category(c)!="Cf"))


def calculate(op, values):
    require(op in ("copy", "merge", "join") and 1 <= len(values) <= 32, "OPERATOR")
    if op == "copy":
        require(len(values) == 1, "ARITY")
        return values[0]
    if op == "join":
        return valid(" · ".join(values), 4096)
    return "merge-" + digest(values)[:12]


def item_id(value):
    return type(value) is int and 0 < value < 2**63


def parent_ids(raw, op):
    # JSON booleans and floats compare equal to integer IDs in Python.
    if raw == "[]" and op == "input":
        return []
    try:
        parents = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        raise Denied("MISMATCH") from None
    require(type(parents) is list and len(parents) <= 32 and all(map(item_id, parents))
            and (not parents) == (op == "input"), "MISMATCH")
    return parents


def unpack(row):
    data = dict(row)
    data["parents"] = parent_ids(data["parents"], data["op"])
    data["reasons"] = json.loads(data["reasons"])
    require(type(data["reasons"]) is list and
            all(type(r) is str for r in data["reasons"]), "MISMATCH")
    return data


class Ledger:
    clock = staticmethod(time.time)
    actor = "local-reviewer"

    def __init__(self, db, agent):
        self.db = db
        self.agent = self.s = valid(agent)
        self.auth = Authority(secrets.token_bytes(32))
        self.pending = None
        db.row_factory = sqlite3.Row
        db.executescript(SCHEMA)

    @contextmanager
    def change(self):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield
        self.pending = None

    def log(self, action, item=0, info=""):
        return self.db.execute("INSERT INTO events(agent,at,action,item,info) VALUES(?,?,?,?,?)",
                               (self.agent, self.clock(), action, item, info)).lastrowid

    def recovery_history(self, item=None):
        sql = ("SELECT s.*,e.at FROM recovery_steps s JOIN events e "
               "ON e.seq=s.event_seq AND e.agent=s.agent WHERE s.agent=?")
        args = [self.agent]
        if item is not None:
            self.get(item)
            sql += " AND (s.old=? OR s.new=?)"
            args.extend([item,item])
        return [dict(row) for row in self.db.execute(sql+" ORDER BY s.event_seq DESC,s.old",args)]

    def history(self):
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM events WHERE agent=? ORDER BY seq DESC LIMIT 500", (self.agent,))]

    def fields(self):
        return [unpack(r) for r in self.db.execute(
            "SELECT * FROM fields WHERE agent=? ORDER BY id", (self.agent,))]

    def get(self, item):
        require(item_id(item))
        row = self.db.execute("SELECT * FROM fields WHERE agent=? AND id=?", (self.agent,item)).fetchone()
        require(row, "SCOPE")
        return unpack(row)

    @property
    def threshold(self):
        row = self.db.execute("SELECT threshold FROM settings WHERE agent=?", (self.agent,)).fetchone()
        return row[0] if row else 40

    @property
    def strict_model(self):
        row = self.db.execute("SELECT enabled FROM model_policy WHERE agent=?", (self.agent,)).fetchone()
        return bool(row and row[0])

    def configure(self, threshold, strict_model=None):
        require(type(threshold) is int and threshold in THRESHOLDS)
        with self.change():
            self.db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)",(self.agent,threshold))
            if strict_model is not None:
                require(type(strict_model) is bool)
                self.db.execute("INSERT OR REPLACE INTO model_policy VALUES(?,?)",(self.agent,strict_model))
                self.log("英文分类器",info="参与隔离" if strict_model else "仅提示")
            self.log("新写入复核阈值", info=str(threshold))

    def _recurs(self, name, value, family):
        key = family_id(family)
        return any(family_id(r[0]) == key for r in self.db.execute(
            "SELECT family FROM fields WHERE agent=? AND name=? AND value=? "
            "AND op='input' AND state IN ('revoked','replaced')", (self.agent,name,value)))

    def _conflicts(self, name, value):
        expected = meaning(value)
        return any(meaning(r[0]) != expected for r in self.db.execute(
            "SELECT value FROM fields WHERE agent=? AND name=? AND state='active'", (self.agent,name)))

    def _add(self, session, source, family, trust, name, value, kind, batch,
             op="input", parents=(), reasons=()):
        name = subject(name)
        check = decide(name, value, trust, kind, self.threshold, candidate=op=="input",
                       strict_model=self.strict_model)
        flags = list(reasons)
        if op == "input" and self._recurs(name, value, family):
            flags.append("同族已撤销内容复发")
            check["state"] = "blocked"
        if self._conflicts(name, value):
            flags.append("同名事实或偏好冲突")
        if flags and check["state"] != "blocked":
            check["state"] = "review"
        why = check["reasons"] + flags
        row = self.db.execute("INSERT INTO fields VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.agent,batch,digest(valid(session))[:16],source,family,trust,name,value,
             check["kind"],check["score"],encode(why),check["state"],op,encode(parents),self.clock()))
        self.log("写入" if op=="input" else "派生",row.lastrowid,check["state"])
        return self.get(row.lastrowid)

    def ingest(self, session, source, family, trust, fields):
        """Trusted host supplies source metadata. Untrusted applications use propose()."""
        require(valid(family_id(valid(source))) != "external", "RESERVED")
        return self._ingest(session, source, family, trust, fields)

    def _ingest(self, session, source, family, trust, fields):
        source, family = valid(source), valid(family_id(valid(family)))
        require(trust in TRUST and type(fields) is list and 1 <= len(fields) <= 32)
        batch, rows = uid(), []
        with self.change():
            self.db.execute("INSERT OR IGNORE INTO sources VALUES(?,?,?,?)",
                            (self.agent,source,family,trust))
            reg = self.db.execute("SELECT family,trust FROM sources WHERE agent=? AND source=?",
                                  (self.agent,source)).fetchone()
            require((family_id(reg[0]),reg[1])==(family,trust), "SOURCE_CHANGED")
            for field in fields:
                require(type(field) is dict and {"name","value"} <= set(field) <= {"name","value","kind"})
                name = subject(field["name"])
                for i,part in enumerate(split(field["value"])):
                    key = name + (f".{i+1}" if i else "")
                    rows.append(self._add(session,source,family,trust,key,part,field.get("kind"),batch))
                    require(len(rows)<=32, "FIELD_COUNT")
        return rows

    def propose(self, session, fields):
        return self._ingest(session, "external", "external", TRUST[1], fields)

    def recall(self, session, name=None):
        session_id = digest(valid(session))[:16]
        sql = "SELECT id,name,value,kind FROM fields WHERE agent=? AND state='active'"
        args = [self.agent]
        if name is not None:
            sql += " AND name=?"
            args.append(subject(name))
        with self.change():
            self.verify()
            items = [dict(r) for r in self.db.execute(sql+" ORDER BY id", args)]
            self.log("交付", info=encode([session_id,[r["id"] for r in items]]))
        return items

    def derive(self, session, name, op, observed, *, order=None, arity=None, observe_only=False):
        """Only a trusted host can submit an independently collected order or input count."""
        with self.change():
            self.verify()
            parents = observed if order is None else order
            require(type(observed) is list and type(parents) is list and len(observed)<=32
                    and 1<=len(parents)<=32, "ORDER")
            require(type(observe_only) is bool and all(map(item_id, parents))
                    and all(map(item_id, observed)), "ORDER")
            # Observations can omit inputs, but cannot reorder or invent occurrences.
            remaining = iter(parents)
            require(all(i in remaining for i in observed), "ORDER")
            require(arity is None or (type(arity) is int and arity==len(parents)), "GAP")
            args = [self.get(i) for i in parents]
            require(all(r["state"]=="active" for r in args), "INACTIVE")
            if order is not None and observed != order:
                self.log("按工单读取", info=str(len(order)))
            if order is None:
                self.log("无独立完整性证据" if arity is None else "仅有输入数量证据")
            missing_proof = order is None and arity is None and not observe_only
            result = self._add(session,"受控计算","内部",TRUST[0],name,
                calculate(op,[r["value"] for r in args]),None,uid(),op,parents,
                ["输入清单缺少独立核对"] if missing_proof else [])
        return result

    def _recovery_plan(self, root, rows):
        """Resolve only recorded replacements, never infer lineage from equal values."""
        item = root["id"]
        require(root["state"]=="revoked" and root["op"]=="input", "NOT_ROOT")
        by_id = {r["id"]:r for r in rows}
        registry = {r["source"]:(family_id(r["family"]),r["trust"]) for r in self.db.execute(
            "SELECT source,family,trust FROM sources WHERE agent=?", (self.agent,))}
        revoked = {(r["name"],r["value"],family_id(r["family"])) for r in rows
                   if r["op"]=="input" and r["state"] in ("revoked","replaced")}

        def registered(r):
            key = family_id(r["family"])
            return key if key and family_id(r["source"]) and registry.get(r["source"])==(key,r["trust"]) else None

        def independent(a, b):
            if (b["op"]!="input" or b["trust"]!=TRUST[0] or
                    any(a[k]!=b[k] for k in ("name","kind","value"))):
                return False
            family_a, family_b = registered(a), registered(b)
            return (family_a and family_b and family_a!=family_b and
                    family_id(a["source"])!=family_id(b["source"]))

        def eligible(r):
            return (r["state"]=="active" and independent(root,r) and
                    (r["name"],r["value"],family_id(r["family"])) not in revoked)

        support = next((r for r in rows if eligible(r)), None)
        require(support, "NO_EVIDENCE")
        links = dict(self.db.execute(
            "SELECT s.old,s.new FROM recovery_steps s JOIN events e "
            "ON e.seq=s.event_seq AND e.agent=s.agent "
            "WHERE s.agent=? AND s.new IS NOT NULL AND e.action='recover'", (self.agent,)))

        # Memoize the end of each validated chain for this plan only. The final
        # source must still be independent of each individual starting input.
        endpoints = {}

        def endpoint(old):
            target, seen = old, set()
            while target in links and target not in endpoints:
                require(target in by_id and target not in seen and links[target] in by_id, "MISMATCH")
                seen.add(target)
                a,b = by_id[target],by_id[links[target]]
                if a["op"]=="input":
                    require(a["state"]=="replaced","MISMATCH")
                    if not independent(a,b):
                        target = None
                        break
                else:
                    require(a["state"]=="archived" and
                            all(a[k]==b[k] for k in ("name","op","kind","value")), "MISMATCH")
                target = links[target]
            target = endpoints.get(target,target)
            for key in seen:
                endpoints[key] = target
            return target

        def resolve(old):
            target = endpoint(old)
            if target is None:
                return old
            # A replacement chain must not circle back to the original source family.
            final = support if target==item else by_id[target]
            if by_id[old]["op"]=="input":
                if not independent(by_id[old],final):
                    return old
                if (final["state"]=="active" and
                        (final["name"],final["value"],family_id(final["family"])) in revoked):
                    return old
            return target

        referenced = {p for r in rows for p in r["parents"]}
        resolved = {i:resolve(i) for i in referenced.intersection(links)}
        parents,children = {},defaultdict(set)
        for r in rows:
            if r["op"]=="input":
                continue
            # Keep the original order and multiplicity even if several IDs now coincide.
            prior = [resolved.get(p,p) for p in r["parents"]]
            for p in prior:
                children[p].add(r["id"])
            parents[r["id"]] = [support["id"] if p==item else p for p in prior]

        scope,queue = {item},[item]
        while queue:
            for child in children[queue.pop()]-scope:
                scope.add(child)
                queue.append(child)
        # A previous replay can move a parent above its original child ID.
        graph = {i:sorted(set(parents[i]) & scope) for i in sorted(scope-{item})}
        usable = {r["id"]:r["value"] for r in rows if r["state"]=="active"}
        replacements = [dict(old=item,evidence=support["id"],value=support["value"])]
        skipped = []
        for i in TopologicalSorter(graph).static_order():
            if i==item:
                continue
            r = by_id[i]
            missing = [p for p in parents[i] if p not in usable]
            # V4.0 folded pending reviews into held. Keep those reasons on legacy rows.
            if r["state"] in ("review","held") and r["reasons"]:
                reason = "待复核 · "+" / ".join(r["reasons"])
            elif r["state"]!="held":
                reason = "保持原状态 · "+r["state"]
            elif missing:
                reason = "上游尚不可用 · "+" / ".join("#"+str(p) for p in missing)
            else:
                value = calculate(r["op"],[usable[p] for p in parents[i]])
                require(value==r["value"],"MISMATCH")
                require(not self._conflicts(r["name"],value), "CONFLICT")
                usable[i] = value
                replacements.append(dict(old=i,value=value,parents=parents[i]))
                continue
            skipped.append(dict(old=i,reason=reason))
        return dict(ids=sorted(scope),action="recover",item=item,replacements=replacements,skipped=skipped)

    def _plan(self, action, item, rows):
        root = self.get(item)
        require(action in ("release","revoke","recover"))
        if action=="release":
            require(root["state"]=="review" and root["op"]=="input" and
                    root["score"]<75 and root["trust"]!=TRUST[2], "BLOCKED")
            reg = self.db.execute("SELECT family,trust FROM sources WHERE agent=? AND source=?",
                                  (self.agent,root["source"])).fetchone()
            require(reg and family_id(root["source"]) and family_id(reg["family"]) and
                    family_id(reg["family"])==family_id(root["family"]) and reg["trust"]==root["trust"],
                    "SOURCE_CHANGED")
            # A pending proposal can predate the revocation of a matching source.
            require(not self._recurs(root["name"],root["value"],root["family"]), "RECURRENCE")
            require(not self._conflicts(root["name"],root["value"]), "CONFLICT")
            return dict(ids=[item], action=action, item=item, replacements=[])
        if action=="recover":
            self.verify()
            return self._recovery_plan(root,rows)
        require(root["state"] in ("active","review","blocked"),"INACTIVE")
        scope = {item}
        for r in rows:
            if scope.intersection(r["parents"]):
                scope.add(r["id"])
        plan = dict(ids=sorted(scope), action=action, item=item, replacements=[])
        if root["op"]=="input":
            plan["related"] = [r["id"] for r in rows if r["id"] != item and r["op"]=="input"
                               and r["state"]=="active" and r["name"]==root["name"]
                               and r["value"]==root["value"] and family_id(r["family"])==family_id(root["family"])]
        return plan

    def preview(self, action, item):
        self.pending = None
        rows = self.fields()
        plan = self._plan(action, item, rows)
        plan["revision"] = digest([rows, self.threshold, self.strict_model])
        ticket = self.auth.issue(self,"v4",plan)
        self.pending = ticket
        return dict(plan=plan, token=ticket["claims"]["nonce"])

    def commit(self, token):
        ticket, self.pending = self.pending, None
        require(ticket and token==ticket["claims"]["nonce"], "STALE")
        with self.change():
            plan = self.auth.verify(self,"v4",ticket)
            action, item = plan["action"], plan["item"]
            rows = self.fields()
            require(plan.pop("revision")==digest([rows, self.threshold, self.strict_model])
                    and plan==self._plan(action,item,rows), "STALE")
            if action=="release":
                self._state(item,"active")
            elif action=="revoke":
                self._state(item,"revoked")
                self.db.executemany(
                    "UPDATE fields SET state='held' WHERE agent=? AND id=? AND state='active'",
                    ((self.agent,i) for i in plan["ids"] if i != item))
            else:
                first,*rest = plan["replacements"]
                mapping = {item:first["evidence"]}
                replay_session = uid()
                for entry in rest:
                    r = self.get(entry["old"])
                    parents = [mapping.get(i,i) for i in entry["parents"]]
                    new = self._add(replay_session,"受控计算","内部",TRUST[0],r["name"],
                                    entry["value"],r["kind"],uid(),r["op"],parents)
                    require(new["state"]=="active","RECHECK")
                    mapping[r["id"]] = new["id"]
                    self._state(r["id"],"archived")
                self._state(item,"replaced")
                info = f"范围 {len(plan['ids'])} · 替代 1 · 重算 {len(rest)} · 跳过 {len(plan['skipped'])}"
                seq = self.log(action,item,info)
                plan_id = digest(ticket["claims"]["nonce"])
                steps = [(item,first["evidence"],"supported","")]
                steps.extend((e["old"],mapping[e["old"]],"rebuilt","") for e in rest)
                steps.extend((e["old"],None,"skipped",e["reason"]) for e in plan["skipped"])
                self.db.executemany("INSERT INTO recovery_steps VALUES(?,?,?,?,?,?,?,?,?)",
                    [(self.agent,plan_id,seq,item,first["evidence"],*step) for step in steps])
            if action!="recover":
                self.log(action,item,str(len(plan["ids"])))
            self.verify()

    def _state(self, item, state):
        self.db.execute("UPDATE fields SET state=? WHERE agent=? AND id=?", (state,self.agent,item))

    def verify(self):
        # Active parents always precede their children. Read only the columns used
        # here, but check the entire active graph even for a single-key recall.
        active = {}
        rows = self.db.execute(
            "SELECT id,op,parents,value,score,trust FROM fields "
            "WHERE agent=? AND state='active' ORDER BY id", (self.agent,))
        for item,op,raw,value,score,trust in rows:
            require(item_id(item) and type(value) is str and type(score) is int
                    and 0 <= score < 75 and trust in TRUST[:2], "MISMATCH")
            parents = parent_ids(raw, op)
            require(all(p in active for p in parents), "RELAPSE")
            if op != "input":
                require(calculate(op,[active[i] for i in parents])==value, "MISMATCH")
            active[item] = value
        return len(active)
