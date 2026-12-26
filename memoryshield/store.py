"""Trusted local service. A Store belongs to one actor, scope and thread."""
import hashlib
import hmac
import json
import math
from pathlib import Path
import secrets
import sqlite3
import time
from contextlib import contextmanager


class Denied(ValueError):
    """Stable reason codes safe to return across the tool boundary."""


def require(condition, code="INVALID"):
    if not condition:
        raise Denied(code)


def valid(value, limit=128):
    require(isinstance(value, str) and value.strip() and len(value) <= limit
            and "\x00" not in value and not any(0xD800 <= ord(c) <= 0xDFFF for c in value))
    return value


def encode(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate member")
    return result


def _finite(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def strict_decoder():
    """Reject ambiguous object members and non-finite numbers, including overflow."""
    return json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_finite, parse_float=_finite)


def strict_json(raw):
    return strict_decoder().decode(raw.decode("utf8"))


def digest(data):
    return hashlib.sha256(encode(data).encode()).hexdigest()


def uid():
    return secrets.token_hex(16)


class Store:
    def __init__(self, path, scope, *, actor="operator", clock=time.time, timeout=1.0, wal=False,
                 open_mode="create", cursor_key=None):
        require(isinstance(scope, tuple) and len(scope) == 3)
        self.s = encode([valid(x) for x in scope])
        self.actor = valid(actor)
        self.clock = clock
        self._cursor_key = secrets.token_bytes(32) if cursor_key is None else cursor_key
        require(type(self._cursor_key) is bytes and len(self._cursor_key) == 32, "CURSOR_KEY")
        if wal:
            require(sqlite3.sqlite_version_info >= (3, 51, 3), "WAL_VERSION")
        require(open_mode in ("create","ro","rw"), "OPEN_MODE")
        existing = open_mode != "create"
        if existing:
            require(not wal, "JOURNAL_MODE")
            path = Path(path).resolve().as_uri() + "?mode=" + open_mode
        self.db = sqlite3.connect(path, timeout=timeout, isolation_level=None, uri=existing)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA foreign_keys=ON")
            require(self.db.execute("PRAGMA foreign_keys").fetchone()[0], "FOREIGN_KEYS")
            mode = self.db.execute("PRAGMA journal_mode").fetchone()[0]
            if wal:
                require(self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "WAL")
            else:
                require(mode in ("delete", "memory"), "JOURNAL_MODE")
            self.db.execute("PRAGMA synchronous=FULL")
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            require(version in (0, 1), "SCHEMA")
            if version == 0:
                require(not existing, "NOT_MEMORYSHIELD")
                require(not self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone(),
                        "NOT_MEMORYSHIELD")
                schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf8")
                self.db.executescript("BEGIN IMMEDIATE;\n" + schema + "\nCOMMIT;")
            require(not self.db.execute("PRAGMA foreign_key_check").fetchone(), "INTEGRITY")
            if not self.one("SELECT 1 FROM scopes WHERE s=?"):
                require(not existing, "SCOPE_NOT_FOUND")
                self.sql("INSERT OR IGNORE INTO scopes(s) VALUES(?)")
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def sql(self, query, *params):
        return self.db.execute(query, (self.s, *params))

    def one(self, query, *params):
        return self.sql(query, *params).fetchone()

    @contextmanager
    def transaction(self, write=False):
        try:
            self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield
            self.db.commit()
        except BaseException as exc:
            self.db.rollback()
            if isinstance(exc, sqlite3.OperationalError) and getattr(
                    exc, "sqlite_errorcode", 0) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise Denied("BUSY") from exc
            raise

    def status(self):
        return dict(self.one("SELECT rev,epoch,frozen FROM scopes WHERE s=?"))

    def active(self):
        require(not self.status()["frozen"], "FROZEN")

    def change(self, action, data, perform, request=None, *, emergency=False):
        request = uid() if request is None else valid(request)
        fingerprint = digest(data)
        with self.transaction(True):
            if not emergency:
                self.active()
            old = self.one("SELECT * FROM audit WHERE s=? AND actor=? AND action=? AND request=?",
                           self.actor, action, request)
            if old:
                require(old["digest"] == fingerprint, "REQUEST_CONFLICT")
                # An old successful replay cannot attest to current visibility.
                if action == "replay":
                    return perform()
                result = json.loads(old["result"])
                if action == "derive" and result["state"] == "PUBLISHED":
                    node = self.node(result["id"])
                    require(node["id"] in self.eligible() and
                            self.head(node["k"])["current_id"] == node["id"], "UNAVAILABLE")
                return result
            result = perform()
            # An untrusted proposal is never active and must not invalidate pending approvals.
            if action not in ("proposal", "replay"):
                self.sql("UPDATE scopes SET rev=rev+1 WHERE s=?")
            self.sql("INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)", self.actor, action,
                     request, fingerprint, encode(result), self.status()["rev"], self.clock())
            return result

    def approve(self, purpose, payload, ttl=120, *, deadline=None):
        """Private operator channel. Keep the opaque one-use capability off the tool wire."""
        require(purpose in ("confirm", "revoke", "recover", "rebuild"))
        require(type(ttl) is int and 0 < ttl <= 600)
        token = secrets.token_urlsafe(32)
        with self.transaction(True):
            now = self.clock()
            expires = now + ttl if deadline is None else min(now + ttl, deadline)
            require(expires > now, "EXPIRED")
            self.sql("DELETE FROM approvals WHERE s=? AND expires<=?", now)
            self.sql("INSERT INTO approvals VALUES(?,?,?,?,?,?)", digest(token),
                     self.actor, purpose, digest(payload), expires)
        return token

    def withdraw(self, token):
        with self.transaction(True):
            self.sql("DELETE FROM approvals WHERE s=? AND token_hash=? AND actor=?",
                     digest(token), self.actor)

    def consume(self, purpose, payload, token):
        count = self.sql("""DELETE FROM approvals WHERE s=? AND token_hash=? AND actor=?
                         AND purpose=? AND digest=? AND expires>?""",
                         digest(token), self.actor, purpose, digest(payload), self.clock()).rowcount
        require(count == 1, "APPROVAL")

    def node(self, node_id):
        row = self.one("SELECT * FROM nodes WHERE s=? AND id=?", valid(node_id))
        require(row, "UNAVAILABLE")
        return row

    def head(self, key):
        return self.one("SELECT * FROM heads WHERE s=? AND k=?", valid(key))

    def insert(self, kind, key, revision, body, coverage, parents=(), *, origin=None,
               expires=None, batch=None, receipt=None, approved=False):
        now = self.clock()
        if expires is not None:
            require(type(expires) in (float, int) and math.isfinite(expires) and expires > now, "EXPIRED")
        if batch is not None:
            valid(batch)
        ident = uid()
        self.sql("""INSERT INTO nodes(s,id,kind,k,revision,body,origin,coverage,created,
                 expires,approved,batch,receipt) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 ident, kind, valid(key), revision, valid(body, 8192), origin, coverage,
                 now, expires, int(approved), batch, encode(receipt or {}))
        for parent in parents:
            self.sql("INSERT INTO edges VALUES(?,?,?)", parent, ident)
        if coverage == "UNKNOWN":
            self.sql("INSERT INTO blocked VALUES(?,?,'UNKNOWN')", ident)
        return ident

    def graph(self):
        nodes = {n["id"]: n for n in self.sql("SELECT * FROM nodes WHERE s=? ORDER BY seq")}
        parents = {x: [] for x in nodes}
        for edge in self.sql("SELECT * FROM edges WHERE s=?"):
            parents[edge["child"]].append(edge["parent"])
        return nodes, parents

    @staticmethod
    def _matches_inputs(row, parents):
        # Compare independent persisted representations before admitting a derived value.
        # This is a consistency check, not protection against rewriting the whole database.
        try:
            info = json.loads(row["receipt"])
            if row["approved"]:
                return info.get("method") == "confirmed" and len(parents)==1
            expected = info["expected"]
            if (not isinstance(expected, list) or info["delivered"] != expected
                    or len(expected) != len(parents) or set(expected) != set(parents)):
                return False
            if "delivery" in info:
                claims = info["delivery"]["seal"]["claims"]
                signed = claims["data"]
                return (claims["purpose"] == "delivery-v1" and claims["scope"] == row["s"]
                        and signed["inputs"] == digest(expected) and signed["key"] == row["k"]
                        and signed["revision"] == row["revision"] and signed["output"] == digest(row["body"]))
            return True
        except (AttributeError, KeyError, ValueError, TypeError, RecursionError):
            return False

    def _ancestors(self, candidates):
        # UNION deduplicates shared ancestors. Every join is scope-bound.
        seed = ",".join("?" for _ in candidates)
        needed = f"""WITH RECURSIVE needed(id) AS (
            SELECT id FROM nodes WHERE s=?1 AND id IN ({seed})
            UNION SELECT e.parent FROM needed n JOIN edges e ON e.s=?1 AND e.child=n.id
        ) """
        nodes = {n["id"]: n for n in self.sql(needed + """
            SELECT v.* FROM needed n JOIN nodes v ON v.s=?1 AND v.id=n.id ORDER BY v.seq""",
            *candidates)}
        parents = {i: [] for i in nodes}
        for child, parent in self.sql(needed + """
            SELECT e.child,e.parent FROM needed n JOIN edges e ON e.s=?1 AND e.child=n.id""",
            *candidates):
            parents[child].append(parent)
        return nodes, parents

    def eligible(self, candidates=None):
        """Evaluate within one snapshot. Narrow reads still verify the full ancestry."""
        if candidates is not None and not candidates:
            return {}
        narrow = candidates is not None and len(candidates) <= 32
        nodes, parents = self._ancestors(candidates) if narrow else self.graph()
        now = self.clock()
        if narrow and len(nodes) <= 64:
            heads = {k: self.head(k) for k in {r["k"] for r in nodes.values()}}
            blocked = {i for i in nodes if self.one("SELECT 1 FROM blocked WHERE s=? AND id=?", i)}
        else:
            heads = {r["k"]: r for r in self.sql("SELECT * FROM heads WHERE s=?")}
            blocked = {r[0] for r in self.sql("SELECT id FROM blocked WHERE s=?")}
        good = {}
        for i, r in nodes.items():
            if i in blocked or r["coverage"] == "UNKNOWN" or now < r["created"]:
                continue
            if r["expires"] is not None and now >= r["expires"]:
                continue
            if r["kind"] == "source":
                good[i] = r
                continue
            h = heads.get(r["k"])
            if not h or h["deleted"] or h["revision"] != r["revision"] or h["kind"] != r["kind"]:
                continue
            if not parents[i] or any(p not in good for p in parents[i]):
                continue
            if not self._matches_inputs(r, parents[i]):
                continue
            if r["kind"] == "preference" and not (r["approved"] and r["coverage"] == "COMPLETE"):
                continue
            good[i] = r
        return good

    def recall(self, query="", *, view="all", limit=100):
        return self._read(query, view, limit, False, None)

    def page(self, query="", *, view="all", limit=50, cursor=None):
        return self._read(query, view, limit, True, cursor)

    def _page_ids(self, ids, good, query, view, limit, cursor):
        # Every page re-evaluates eligibility, including time-based changes without a new rev.
        visible = [i for i in ids if i in good and view in ("all", good[i]["kind"])]
        snapshot = digest([self.s, self.actor, self.status(), query, view, limit, visible])
        now = int(self.clock())

        def sign(start, issued):
            body = f"{start}.{issued}.{snapshot}"
            mac = hmac.digest(self._cursor_key, body.encode("ascii"), "sha256").hex()
            return f"{start}.{issued}.{mac}"

        start = 0
        if cursor is not None:
            require(isinstance(cursor,str) and len(cursor) <= 112 and cursor.isascii(), "STALE_CURSOR")
            fields = cursor.split(".")
            require(len(fields)==3 and all(x.isdigit() for x in fields[:2]), "STALE_CURSOR")
            start, issued = map(int, fields[:2])
            require(0 < start < len(visible) and issued <= now < issued + 120 and
                    hmac.compare_digest(sign(start, issued), cursor), "STALE_CURSOR")
        end = start + limit
        return visible[start:end], sign(end, now) if end < len(visible) else None

    def _read(self, query, view, limit, paged, cursor):
        require(view in ("all", "fact", "preference"))
        require(type(limit) is int and 1 <= limit <= 1000)
        if query != "":
            valid(query, 512)
        with self.transaction():
            self.active()
            if query:
                needle = query.casefold()
                ids = [i for i,k,body in self.sql("""
                    SELECT n.id,n.k,n.body FROM heads h JOIN nodes n
                    ON n.s=h.s AND n.id=h.current_id WHERE h.s=? ORDER BY h.k""")
                    if needle in (k + " " + body).casefold()]
            else:
                ids = (h[0] for h in self.sql("SELECT current_id FROM heads WHERE s=? ORDER BY k"))
            good = self.eligible(ids if query else None)
            if paged:
                ids, next_cursor = self._page_ids(ids, good, query, view, limit, cursor)
            rows = []
            for i in ids:
                row = good.get(i)
                if row is None or view not in ("all", row["kind"]):
                    continue
                rows.append({k: row[k] for k in ("id","k","body","kind","revision","coverage")})
                if len(rows) == limit:
                    break
            result = {"rev": self.status()["rev"], "items": rows}
            if paged and next_cursor:
                result["next_cursor"] = next_cursor
            return result
