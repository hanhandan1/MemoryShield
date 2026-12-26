"""Authenticated full SQLite snapshots. Rollback protection requires the separate current receipt."""
import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from memoryshield.keyfile import create_key, load_key
from memoryshield.store import Denied, encode, require

MAGIC = b"MS-DB-01"
MAX_DB = 64*1024*1024
MAX_ARCHIVE = 512*1024*1024
TABLES = {"nodes","heads","edges","approvals","blocked","scopes","audit","incidents"}


def exclusive(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os,"O_BINARY",0), 0o600)
    with os.fdopen(fd,"wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def replace_receipt(path, data):
    temp = path.with_name(".pending-"+secrets.token_hex(12))
    exclusive(temp,data)
    try:
        os.replace(temp,path)
    except OSError:
        temp.unlink(missing_ok=True)
        raise


def inspect(db):
    db.execute("PRAGMA trusted_schema=OFF")
    require(db.execute("PRAGMA user_version").fetchone()[0]==1, "SCHEMA")
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    require(tables==TABLES, "SCHEMA")
    require(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)], "INTEGRITY")
    require(not db.execute("PRAGMA foreign_key_check").fetchone(),"FOREIGN_KEYS")
    for scope,epoch in db.execute("SELECT s,epoch FROM scopes"):
        rows=db.execute("""SELECT i.epoch,b.id FROM incidents i LEFT JOIN blocked b
                          ON b.s=i.s AND b.id=i.root WHERE i.s=? ORDER BY i.epoch""",(scope,)).fetchall()
        require(len(rows)==epoch and all(n==i and v for i,(n,v) in enumerate(rows,1)), "LEDGER")
    require(not db.execute("""SELECT 1 FROM heads h JOIN blocked b
            ON h.s=b.s AND h.current_id=b.id LIMIT 1""").fetchone(), "BLOCKED_HEAD")
    require(not db.execute("""SELECT 1 FROM edges e JOIN nodes a ON a.s=e.s AND a.id=e.parent
            JOIN nodes b ON b.s=e.s AND b.id=e.child WHERE a.seq>=b.seq LIMIT 1""").fetchone(),"DAG")
    return {t:db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in sorted(TABLES)}


def image(path):
    require(path.is_file() and path.stat().st_size<=MAX_DB,"DATABASE_SIZE")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=3)) as src, \
         closing(sqlite3.connect(":memory:")) as copy:
        deadline = time.monotonic()+20
        def progress(status,left,total):
            require(time.monotonic()<deadline,"BACKUP_BUSY")
        require(src.execute("PRAGMA journal_mode").fetchone()[0]=="delete","JOURNAL_MODE")
        src.backup(copy,pages=128,progress=progress,sleep=.05)
        copy.execute("PRAGMA trusted_schema=OFF")
        copy.execute("PRAGMA secure_delete=ON")
        copy.execute("DELETE FROM approvals")
        copy.commit()
        counts=inspect(copy)
        data=copy.serialize()
        require(len(data)<=MAX_DB,"DATABASE_SIZE")
        return data,counts


def preserve_history(old, new):
    """Reject a stale or unrelated database even if someone requests a fresh backup."""
    with closing(sqlite3.connect(":memory:")) as a, closing(sqlite3.connect(":memory:")) as b:
        a.deserialize(old)
        b.deserialize(new)
        for scope,rev,epoch in a.execute("SELECT s,rev,epoch FROM scopes"):
            now=b.execute("SELECT rev,epoch FROM scopes WHERE s=?",(scope,)).fetchone()
            require(now and now[0]>=rev and now[1]>=epoch,"HISTORY_ROLLBACK")
        # These tables are append-only in the current schema. Existing rows must be identical.
        for table in ("nodes","edges","blocked","incidents","audit"):
            previous=a.execute("SELECT * FROM "+table+" ORDER BY rowid")
            current=b.execute("SELECT * FROM "+table+" ORDER BY rowid")
            for row in previous:
                require(row==next(current,None),"HISTORY_ROLLBACK")


@contextmanager
def exclusive_access(key):
    """A crashed process releases the OS lock without deleting recovery metadata."""
    with key.with_suffix(key.suffix+".lock").open("a+b") as f:
        if os.name=="nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def separate(path, archive, key):
    require(not path.is_relative_to(archive) and not path.is_relative_to(key.parent)
            and not archive.is_relative_to(path.parent) and not key.parent.is_relative_to(path.parent),
            "SEPARATE_DIRECTORIES")


class Vault:
    def __init__(self, archive, key):
        self.archive=Path(archive).resolve()
        self.key=Path(key).resolve()
        self.receipt=self.key.with_name(self.key.name+".latest")
        require(self.archive.is_dir() and self.key.is_file(),"MISSING_PATH")
        require(not self.key.is_relative_to(self.archive) and
                not self.archive.is_relative_to(self.key.parent),"SEPARATE_DIRECTORIES")
        self.secret=load_key(self.key)

    def _read(self, path):
        require(path.is_file() and path.stat().st_size<=MAX_DB+64,"SNAPSHOT_SIZE")
        blob=path.read_bytes()
        require(blob.startswith(MAGIC) and len(blob)>36,"FORMAT")
        try:
            data=AESGCM(self.secret).decrypt(blob[8:20],blob[20:],MAGIC)
        except InvalidTag:
            raise Denied("SNAPSHOT_AUTH") from None
        return data,sha256(blob).hexdigest()

    def last(self):
        require(self.receipt.is_file() and self.receipt.stat().st_size<2048,"MISSING_RECEIPT")
        receipt=json.loads(self.receipt.read_text(encoding="utf8"))
        require(isinstance(receipt,dict) and set(receipt)=={"name","state","sequence","created_ns","sha256","mac"}
                and isinstance(receipt.get("mac"),str) and receipt["mac"].isascii(),"RECEIPT_AUTH")
        mac=receipt.pop("mac")
        require(hmac.compare_digest(mac,self._mac(receipt)),"RECEIPT_AUTH")
        return receipt

    def _mac(self,receipt):
        return hmac.digest(self.secret,b"MS-receipt-v1"+encode(receipt).encode(),"sha256").hex()

    def save(self, db, *, initialize=False):
        with exclusive_access(self.key):
            return self._save(Path(db).resolve(),initialize)

    def _save(self,db,initialize):
        require(load_key(self.key)==self.secret,"KEY_CHANGED")
        separate(db,self.archive,self.key)
        if initialize:
            require(not self.receipt.exists() and not any(self.archive.iterdir()),"EXISTING_BACKUP")
            sequence=1
        else:
            previous=self.last()
            sequence=previous["sequence"]+1
        data,counts=image(db)
        if not initialize:
            prior,_=self.latest()
            preserve_history(prior,data)
        nonce=secrets.token_bytes(12)
        blob=MAGIC+nonce+AESGCM(self.secret).encrypt(nonce,data,MAGIC)
        used=sum(p.stat().st_size for p in self.archive.glob("*.msdb"))
        require(used+len(blob)<=MAX_ARCHIVE,"ARCHIVE_LIMIT")
        name=f"{sequence:08d}-{secrets.token_hex(10)}.msdb"
        dest=self.archive/name
        exclusive(dest,blob)
        check,stamp=self._read(dest)
        require(check==data,"READBACK")
        meta=dict(name=name,sequence=sequence,created_ns=time.time_ns(),sha256=stamp,
                  state=sha256(data).hexdigest())
        raw=encode(dict(meta,mac=self._mac(meta))).encode()
        if initialize:
            exclusive(self.receipt,raw)
        else:
            replace_receipt(self.receipt,raw)
        return dict(snapshot=name,counts=counts,bytes=len(blob))

    def latest(self, name=None):
        meta=self.last()
        require(name is None or name==meta["name"],"STALE_SNAPSHOT")
        data,stamp=self._read(self.archive/meta["name"])
        require(stamp==meta["sha256"] and sha256(data).hexdigest()==meta["state"],"STALE_SNAPSHOT")
        with closing(sqlite3.connect(":memory:")) as test:
            test.deserialize(data)
            counts=inspect(test)
            require(counts["approvals"]==0,"LIVE_APPROVALS")
        return data,counts

    def status(self, db):
        """Compare durable audit entries with the last published backup, without updating either."""
        with exclusive_access(self.key):
            require(load_key(self.key)==self.secret,"KEY_CHANGED")
            data,counts=self.latest()
            live,actual=image(Path(db).resolve())
            current=live==data and actual==counts
            if not current:
                preserve_history(data,live)
            return dict(current=current, pending_audit_entries=actual["audit"]-counts["audit"])

    def restore(self, dest, *, name=None):
        with exclusive_access(self.key):
            return self._restore(Path(dest).resolve(),name)

    def _restore(self,dest,name):
        require(load_key(self.key)==self.secret,"KEY_CHANGED")
        separate(dest,self.archive,self.key)
        require(dest.parent.is_dir() and not dest.exists(),"NEW_TARGET_REQUIRED")
        require(not any(Path(str(dest)+suffix).exists() for suffix in ("-wal","-shm","-journal")),
                "SIDECAR_EXISTS")
        data,counts=self.latest(name)
        with tempfile.TemporaryDirectory(dir=dest.parent,prefix=".restore-") as d:
            stage=Path(d)/"verified.sqlite3"
            exclusive(stage,data)
            with closing(sqlite3.connect(stage.as_uri()+"?mode=ro",uri=True)) as conn:
                require(inspect(conn)==counts,"RESTORE_CHECK")
            # Publish only a verified file. Hard linking fails if a concurrent writer won.
            os.link(stage,dest)
        return counts


def main():
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("keygen","init","backup","verify","status","restore"))
    p.add_argument("--key",type=Path,required=True)
    p.add_argument("--archive",type=Path)
    p.add_argument("--db",type=Path)
    a=p.parse_args()
    if a.action=="keygen":
        create_key(a.key)
        return
    require(a.archive and (a.db or a.action=="verify"),"PATHS_REQUIRED")
    vault=Vault(a.archive,a.key)
    if a.action=="verify":
        result=vault.latest()[1]
    elif a.action=="status":
        result=vault.status(a.db)
    elif a.action=="restore":
        result=vault.restore(a.db)
    else:
        result=vault.save(a.db,initialize=a.action=="init")
    print(encode(result))
    if a.action=="status" and not result["current"]:
        raise SystemExit(2)


if __name__=="__main__":
    main()
