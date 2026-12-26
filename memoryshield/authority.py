"""Local HMAC attestations and non-destructive logical checkpoint recovery."""
import hmac
from .keyfile import create_key
from .store import digest, encode, require, uid


class Authority:
    def __init__(self, key):
        require(type(key) is bytes and len(key) == 32, "KEY")
        self._key = key

    def same_key(self, other):
        return isinstance(other, Authority) and hmac.compare_digest(self._key, other._key)

    def _mac(self, claims):
        return hmac.digest(self._key, encode(claims).encode("utf8"), "sha256").hex()

    def issue(self, s, purpose, data, lifetime=120):
        now = s.clock()
        claims = dict(format=1, scope=s.s, actor=s.actor, purpose=purpose, issued=now,
                      expires=now+lifetime, nonce=uid(), data=data)
        return {"claims": claims, "mac": self._mac(claims)}

    def verify(self, s, purpose, envelope):
        require(type(envelope) is dict and set(envelope) == {"claims","mac"}, "INVALID_RECEIPT")
        c, mac = envelope["claims"], envelope["mac"]
        require(type(c) is dict and isinstance(mac, str) and mac.isascii()
                and hmac.compare_digest(self._mac(c), mac), "INVALID_RECEIPT")
        require(c["format"] == 1 and c["scope"] == s.s and c["actor"] == s.actor
                and c["purpose"] == purpose, "INVALID_RECEIPT")
        require(c["issued"] <= s.clock() < c["expires"], "EXPIRED")
        return c["data"]

    @staticmethod
    def _lineage(s):
        # Bind every version to its actual parents, source revision, transform and value.
        nodes, parents = s.graph()
        stamps = {}
        for i, row in nodes.items():
            stamps[i] = digest([dict(row), sorted(stamps[p] for p in parents[i])])
        return stamps

    def checkpoint(self, s):
        with s.transaction():
            s.active()
            stamps, good = self._lineage(s), s.eligible()
            rows = [{"key":h["k"], "revision":h["revision"], "id":h["current_id"],
                     "stamp":stamps[h["current_id"]]}
                    for h in s.sql("SELECT * FROM heads WHERE s=? ORDER BY k")
                    if h["current_id"] in good]
            return self.issue(s, "checkpoint", dict(state=s.status(), entries=rows), 30*86400)

    def rekey(self, s, envelope, replacement):
        """Reauthenticate a verified checkpoint or anchor without extending its validity."""
        require(isinstance(replacement, Authority)
                and not hmac.compare_digest(self._key, replacement._key), "KEY_UNCHANGED")
        require(isinstance(envelope, dict) and isinstance(envelope.get("claims"),dict),
                "INVALID_RECEIPT")
        purpose = envelope["claims"].get("purpose")
        require(purpose in ("checkpoint","ledger-v1"), "INVALID_RECEIPT")
        self.verify(s, purpose, envelope)
        claims = envelope["claims"]
        return dict(claims=claims, mac=replacement._mac(claims))

    @staticmethod
    def _ledger(s, epoch):
        incidents = [dict(row) for row in s.sql(
            "SELECT id,root,epoch,affected FROM incidents WHERE s=? AND epoch<=? ORDER BY epoch",
            epoch)]
        require(len(incidents)==epoch and all(r["epoch"]==i for i,r in enumerate(incidents,1)),
                "LEDGER_INCOMPLETE")
        blocks = {r["id"]:r["reason"] for r in s.sql("SELECT id,reason FROM blocked WHERE s=?")}
        require(all(row["root"] in blocks for row in incidents), "LEDGER_INCOMPLETE")
        return digest(incidents), blocks

    def _bound_state(self, s, state):
        ledger, blocks = self._ledger(s, state["epoch"])
        result = dict(state=state, ledger=ledger, blocks=blocks)
        if state["frozen"]:
            heads = [dict(h) for h in s.sql("SELECT * FROM heads WHERE s=? ORDER BY k")]
            result["frozen_digest"] = digest([heads, self._lineage(s)])
        return result

    def anchor(self, s):
        """Keep the newest signed lower bound outside the database backup."""
        with s.transaction():
            state = s.status()
            return self.issue(s,"ledger-v1",self._bound_state(s, state),30*86400)

    def _check_anchor(self, s, anchor):
        claim = self.verify(s,"ledger-v1",anchor)
        floor = claim["state"]
        state = s.status()
        require(state["epoch"]>=floor["epoch"] and state["rev"]>=floor["rev"]
                and state["frozen"]>=floor["frozen"],"ROLLBACK_SUSPECTED")
        ledger, blocks = self._ledger(s,floor["epoch"])
        require(ledger==claim["ledger"] and
                all(blocks.get(i)==reason for i,reason in claim["blocks"].items()),"LEDGER_CHANGED")
        if state["epoch"]!=floor["epoch"]:
            self._ledger(s,state["epoch"])

    def _candidates(self, s, envelope, anchor=None):
        if anchor is not None:
            self._check_anchor(s,anchor)
        payload = self.verify(s, "checkpoint", envelope)
        status = s.status()
        require(payload["state"]["epoch"] <= status["epoch"]
                and payload["state"]["rev"] <= status["rev"], "ROLLBACK_SUSPECTED")
        stamps, good = self._lineage(s), s.eligible()
        actions = []
        for entry in payload["entries"]:
            i = entry["id"]
            head = s.head(entry["key"])
            if stamps.get(i) != entry["stamp"]:
                reason = "MISSING_OR_CHANGED"
            elif not head or head["deleted"] or head["revision"] != entry["revision"]:
                reason = "SUPERSEDED"
            elif i not in good:
                reason = "INELIGIBLE"
            elif head["current_id"] == i:
                reason = "CURRENT"
            elif head["current_id"] is not None:
                reason = "OCCUPIED"
            else:
                reason = "RESTORE"
            actions.append(dict(entry, action=reason))
        plan = {"state":status, "actions":actions, "checkpoint":digest(envelope)}
        if anchor is not None:
            plan["anchor"] = digest(anchor)
        return plan

    def preview(self, s, envelope, *, anchor=None):
        with s.transaction():
            s.active()
            return self._candidates(s, envelope, anchor)

    def restore(self, s, envelope, plan, approval, *, anchor=None):
        self.verify(s, "checkpoint", envelope)
        def commit():
            s.consume("recover", plan, approval)
            require(self._candidates(s, envelope, anchor) == plan, "STALE_PLAN")
            restored = 0
            for row in plan["actions"]:
                if row["action"] != "RESTORE":
                    continue
                updated = s.sql("""UPDATE heads SET current_id=?2 WHERE s=?1 AND k=?3
                                AND revision=?4 AND current_id IS NULL AND deleted=0""",
                                row["id"], row["key"], row["revision"]).rowcount
                require(updated == 1, "STALE_PLAN")
                restored += 1
            return {"restored":restored, "skipped":len(plan["actions"])-restored}
        return s.change("restore", plan, commit, request=envelope["claims"]["nonce"])
