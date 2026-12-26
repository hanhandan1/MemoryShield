PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS scopes(
 s TEXT PRIMARY KEY, rev INTEGER NOT NULL DEFAULT 0, epoch INTEGER NOT NULL DEFAULT 0,
 frozen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS nodes(
 seq INTEGER PRIMARY KEY, s TEXT NOT NULL REFERENCES scopes(s), id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('source','fact','preference','proposal')),
 k TEXT NOT NULL, revision INTEGER NOT NULL, body TEXT NOT NULL, origin TEXT,
 coverage TEXT NOT NULL CHECK(coverage IN ('COMPLETE','CONSERVATIVE','UNKNOWN')),
 created REAL NOT NULL, expires REAL, approved INTEGER NOT NULL,
 batch TEXT, receipt TEXT NOT NULL, UNIQUE(s,id), UNIQUE(s,origin),
 UNIQUE(s,id,k,revision)
);
CREATE INDEX IF NOT EXISTS candidates ON nodes(s,k,revision);
CREATE TABLE IF NOT EXISTS edges(
 s TEXT, parent TEXT, child TEXT, PRIMARY KEY(s,parent,child),
 FOREIGN KEY(s,parent) REFERENCES nodes(s,id),
 FOREIGN KEY(s,child) REFERENCES nodes(s,id)
);
CREATE INDEX IF NOT EXISTS ancestors ON edges(s,child);
CREATE TRIGGER IF NOT EXISTS dag BEFORE INSERT ON edges
BEGIN
 SELECT CASE WHEN NOT EXISTS(
 SELECT 1 FROM nodes p, nodes c WHERE p.s=new.s AND c.s=new.s AND
 p.id=new.parent AND c.id=new.child AND p.seq<c.seq AND c.kind!='source'
 ) THEN RAISE(ABORT,'invalid dependency') END;
END;
CREATE TABLE IF NOT EXISTS heads(
 s TEXT NOT NULL REFERENCES scopes(s), k TEXT NOT NULL, revision INTEGER NOT NULL,
 kind TEXT NOT NULL, current_id TEXT, deleted INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(s,k), FOREIGN KEY(s,current_id,k,revision) REFERENCES nodes(s,id,k,revision)
);
CREATE TABLE IF NOT EXISTS blocked(
 s TEXT, id TEXT, reason TEXT NOT NULL,
 PRIMARY KEY(s,id), FOREIGN KEY(s,id) REFERENCES nodes(s,id)
);
CREATE TABLE IF NOT EXISTS incidents(
 s TEXT, id TEXT, root TEXT NOT NULL, epoch INTEGER NOT NULL, affected TEXT NOT NULL,
 PRIMARY KEY(s,id), UNIQUE(s,root), FOREIGN KEY(s,root) REFERENCES nodes(s,id)
);
CREATE TABLE IF NOT EXISTS approvals(
 s TEXT REFERENCES scopes(s), token_hash TEXT, actor TEXT NOT NULL, purpose TEXT NOT NULL,
 digest TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(s,token_hash)
);
CREATE TABLE IF NOT EXISTS audit(
 s TEXT REFERENCES scopes(s), actor TEXT, action TEXT, request TEXT,
 digest TEXT NOT NULL, result TEXT NOT NULL, rev INTEGER NOT NULL, at REAL NOT NULL,
 PRIMARY KEY(s,actor,action,request)
);
PRAGMA user_version=1;
