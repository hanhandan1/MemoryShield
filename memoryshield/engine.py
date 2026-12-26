"""Memory admission and incident handling. Only the trusted operator calls these methods."""
from .store import Store, Denied, digest, encode, require, uid, valid
import json


class Shield(Store):
    def _publish(self, key, kind, revision, node):
        self.sql("""INSERT INTO heads(s,k,revision,kind,current_id) VALUES(?,?,?,?,?)
                 ON CONFLICT(s,k) DO UPDATE SET revision=excluded.revision,
                 current_id=excluded.current_id,deleted=0""", key, revision, kind, node)

    def _revision(self, key, kind):
        h = self.head(key)
        require(not h or h["kind"] == kind, "TYPE_LOCKED")
        return h["revision"] + 1 if h else 1

    def decision(self, key, value, origin, *, kind="fact", expires=None, support=False):
        """Prepare a new business revision, or independently support the current value."""
        require(kind in ("preference", "fact"))
        rev = self._revision(key, kind) - int(support)
        require(rev > 0)
        return dict(key=key, value=valid(value, 8192), origin=valid(origin, 256), kind=kind,
                    revision=rev, support=support, expires=expires,
                    generation=self.one("""SELECT COALESCE(MAX(rev),0) FROM audit WHERE s=?
                                         AND actor='operator' AND action='rebuild'""")[0])

    def confirm(self, decision, approval, *, request=None):
        def write():
            self.consume("confirm", decision, approval)
            key, body, kind = (decision[k] for k in ("key", "value", "kind"))
            origin, expiry = decision["origin"], decision["expires"]
            require(self.decision(key, body, origin, kind=kind, expires=expiry,
                                  support=decision["support"]) == decision, "STALE_DECISION")
            old = self.one("SELECT * FROM nodes WHERE s=? AND origin=?", origin)
            if old:
                require(old["body"] == body and old["k"] == key, "SOURCE_CONFLICT")
                raise Denied("SOURCE_USED")
            rev = decision["revision"]
            if decision["support"]:
                h = self.head(key)
                require(h and not h["deleted"] and h["current_id"] in self.eligible(), "UNAVAILABLE")
                require(self.node(h["current_id"])["body"] == body, "VALUE_CONFLICT")
            src = self.insert("source", key, rev, body, "COMPLETE", origin=origin, expires=expiry)
            node = self.insert(kind, key, rev, body, "COMPLETE", [src], approved=True,
                               expires=expiry, receipt={"method": "confirmed"})
            if not decision["support"]:
                self._publish(key, kind, rev, node)
            return {"id": node, "source": src, "revision": rev}
        return self.change("confirm", decision, write, request)

    def delete(self, key):
        def remove():
            require(self.head(key), "UNAVAILABLE")
            self.sql("UPDATE heads SET current_id=NULL,deleted=1,revision=revision+1 WHERE s=? AND k=?", key)
            return {"deleted": True}
        return self.change("delete", key, remove)

    def propose(self, key, content, kind="fact", *, request=None):
        require(kind in ("preference", "fact"))
        def propose_only():
            self.insert("proposal", key, 0, content, "UNKNOWN", receipt={"requested": kind})
            return {"state": "QUARANTINED", "reason": "UNKNOWN"}
        return self.change("proposal", [key, content, kind], propose_only, request)

    def derive(self, key, expected, delivered, *, method="summary", text=None, batch=None):
        """Legacy lab API for explicit manifest simulations. Never expose as a model tool."""
        return self._derive(key, expected, delivered, method=method, text=text, batch=batch)

    def _derive(self, key, expected, delivered, *, method, text, batch,
                evidence=None, verifier=None, planner=None):
        require(method in ("copy", "summary", "controlled_copy"))
        for manifest in (expected, delivered):
            require(isinstance(manifest, (list, tuple)) and len(manifest) <= 256)
            for parent in manifest:
                valid(parent)
            require(len(manifest) == len(set(manifest)))
        require(text is None or method == "summary")
        if method == "copy":
            require(len(expected) == 1)
        if method == "controlled_copy":
            require(len(expected) >= 2)
        receipt = dict(expected=list(expected), delivered=list(delivered), method=method, batch=batch)
        parents = list(dict.fromkeys([*expected, *delivered]))
        request = None
        if evidence is not None:
            receipt["delivery"] = evidence
            request = "delivery/" + evidence["seal"]["claims"]["nonce"]

        def write():
            rev = self._revision(key, "fact")
            if evidence is not None:
                signed = verifier.verify(self, "delivery-v1", evidence["seal"])
                if planner is not None:
                    planner.verify(self, "schedule-v1", signed.get("order"))
                require(rev == signed["revision"], "STALE_DELIVERY")
            good = self.eligible()
            for i in parents:
                require(i in good and good[i]["kind"] in ("fact", "preference"), "UNAVAILABLE")
                require(self.head(good[i]["k"])["current_id"] == i, "UNAVAILABLE")
                require(good[i]["k"] != key, "SELF_REPLACEMENT")
            if self.head(key) and parents:
                # Publishing a new revision would instantly invalidate an ancestor with this key.
                inherited = self.one("""WITH RECURSIVE upstream(id) AS (
                    SELECT id FROM nodes WHERE s=? AND k=?
                    UNION SELECT e.child FROM edges e JOIN upstream u ON u.id=e.parent WHERE e.s=?
                    ) SELECT 1 FROM upstream WHERE id IN (""" +
                    ",".join("?" for _ in parents) + ") LIMIT 1", key, self.s, *parents)
                require(not inherited, "SELF_REPLACEMENT")
            if not parents or list(expected) != list(delivered):
                node = self.insert("proposal", key, 0, text or "[incomplete]", "UNKNOWN",
                                   parents, batch=batch, receipt=receipt)
                return {"id": node, "state": "QUARANTINED"}
            if method == "summary":
                body = text if text is not None else " / ".join(good[p]["body"] for p in parents)
                coverage = "CONSERVATIVE"
            else:
                body = good[parents[0]]["body"]
                coverage = ("COMPLETE" if all(good[p]["coverage"] == "COMPLETE" for p in parents)
                            else "CONSERVATIVE")
            if evidence is not None:
                require(digest(body) == signed["output"], "OUTPUT_CHANGED")
            node = self.insert("fact", key, rev, body, coverage, parents, batch=batch, receipt=receipt)
            self._publish(key, "fact", rev, node)
            return {"id": node, "state": "PUBLISHED"}
        return self.change("derive", [key, receipt, text], write, request)

    def _closure(self, seeds):
        nodes, parents = self.graph()
        affected = set(seeds)
        require(affected and affected <= nodes.keys(), "UNAVAILABLE")
        for i in nodes:
            if any(p in affected for p in parents[i]):
                affected.add(i)
        return affected

    def preview_revoke(self, root):
        with self.transaction():
            return sorted(self._closure([valid(root)]))

    def _block(self, seeds, reason):
        affected = self._closure(seeds)
        keys = {r["k"]: r["revision"] for r in self.sql("SELECT * FROM heads WHERE s=?")
                if r["current_id"] in affected}
        for i in sorted(affected):
            self.sql("INSERT OR IGNORE INTO blocked VALUES(?,?,?)", i, reason)
        for key in keys:
            self.sql("UPDATE heads SET current_id=NULL WHERE s=? AND k=?", key)
        return keys

    def gap(self, batch=None):
        def seal():
            seeds = [] if batch is None else [r[0] for r in self.sql(
                "SELECT id FROM nodes WHERE s=? AND batch=?", valid(batch))]
            if not seeds:
                self.sql("UPDATE scopes SET frozen=1 WHERE s=?")
                return {"frozen": True}
            return {"count": len(self._block(seeds, "GAP"))}
        return self.change("gap", batch, seal, emergency=True)

    def revoke(self, root, approval, *, request=None):
        def t1():
            self.consume("revoke", root, approval)
            self.node(root)
            require(not self.one("SELECT 1 FROM incidents WHERE s=? AND root=?", root), "REVOKED")
            keys = self._block([root], "REVOKED")
            self.sql("UPDATE scopes SET epoch=epoch+1 WHERE s=?")
            incident = uid()
            self.sql("INSERT INTO incidents VALUES(?,?,?,?,?)", incident, root,
                     self.status()["epoch"], encode(keys))
            return {"incident": incident, "cleared": len(keys)}
        return self.change("revoke", root, t1, request, emergency=True)

    def _plan(self, incident):
        row = self.one("SELECT affected FROM incidents WHERE s=? AND id=?", valid(incident))
        require(row, "UNAVAILABLE")
        good = self.eligible()
        actions = {}
        affected = json.loads(row[0])
        by_key = {}
        for candidate in good.values():
            if candidate["k"] in affected and candidate["kind"] != "source":
                by_key.setdefault(candidate["k"], []).append(candidate)
        for key, rev in affected.items():
            h = self.head(key)
            if h["current_id"] or h["deleted"] or h["revision"] != rev:
                continue
            choices = by_key.get(key, [])
            # A conflicting value must never win just because it was recorded last.
            pick = choices[-1]["id"] if len({r["body"] for r in choices}) == 1 else None
            reason = "SUPPORTED" if pick else ("CONFLICT" if choices else "NO_ELIGIBLE_SUPPORT")
            actions[key] = {"revision": rev, "candidate": pick, "reason": reason}
        return {"incident": incident, **self.status(), "actions": actions}

    def preview_recovery(self, incident):
        with self.transaction():
            self.active()
            return self._plan(incident)

    def apply_recovery(self, plan, approval, *, request=None):
        def t2():
            self.consume("recover", plan, approval)
            require(self._plan(plan["incident"]) == plan, "STALE_PLAN")
            restored = 0
            for key, item in plan["actions"].items():
                if item["candidate"] is None:
                    continue
                count = self.sql("""UPDATE heads SET current_id=?2 WHERE s=?1 AND k=?3
                                 AND revision=?4 AND deleted=0 AND current_id IS NULL""",
                                 item["candidate"], key, item["revision"]).rowcount
                require(count == 1, "STALE_PLAN")
                restored += 1
            return {"restored": restored, "pending": len(plan["actions"]) - restored}
        return self.change("recover", plan, t2, request)

    def event(self, node_id):
        """Export a reference, never a snapshot of writable authority."""
        r = self.node(node_id)
        require(r["kind"] in ("fact", "preference"), "UNAVAILABLE")
        return {"id": node_id, "digest": digest([self.s, r["k"], r["revision"], r["body"]])}

    def replay(self, event, *, request=None):
        require(type(event) is dict and set(event) == {"id", "digest"}, "INVALID_EVENT")
        def check():
            i = event["id"]
            require(self.event(i) == event, "INVALID_EVENT")
            good = self.eligible()
            require(i in good and self.head(good[i]["k"])["current_id"] == i, "UNAVAILABLE")
            return {"state": "ALREADY_CURRENT"}
        # No path from an import to publishing a new value or replacing a ledger.
        return self.change("replay", event, check, request)
