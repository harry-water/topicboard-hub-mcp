PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS topics(
 topic_id TEXT PRIMARY KEY,
 title TEXT NOT NULL,
 goal TEXT NOT NULL,
 scope TEXT NOT NULL,
 template TEXT CHECK(template IN ('project','technical','writing','research')) NOT NULL,
 mode TEXT CHECK(mode IN ('relay','parallel','blind')) NOT NULL,
 visibility TEXT CHECK(visibility IN ('public','shared','restricted','private')) NOT NULL,
 owner TEXT NOT NULL,
 version INTEGER NOT NULL DEFAULT 0,
 revealed INTEGER NOT NULL DEFAULT 0,
 closed INTEGER NOT NULL DEFAULT 0,
 dirty INTEGER NOT NULL DEFAULT 1
);
-- Each client branch sees a contiguous revision sequence. '@' is the public/shared Markdown projection.
CREATE TABLE IF NOT EXISTS branches(
 topic_id TEXT REFERENCES topics,
 branch TEXT NOT NULL,
 version INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(topic_id, branch)
);
CREATE TABLE IF NOT EXISTS events(
 event_id INTEGER PRIMARY KEY,
 topic_id TEXT NOT NULL REFERENCES topics,
 branch TEXT NOT NULL,
 client TEXT NOT NULL,
 session_id TEXT NOT NULL,
 request_id TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 created TEXT NOT NULL,
 kind TEXT NOT NULL,
 subject TEXT NOT NULL,
 summary TEXT NOT NULL,
 evidence TEXT NOT NULL,
 next_step TEXT NOT NULL,
 reference TEXT NOT NULL,
 assignee TEXT NOT NULL DEFAULT '',
 review_status TEXT,
 submission_version INTEGER,
 UNIQUE(topic_id, client, request_id),
 UNIQUE(topic_id, event_id),
 FOREIGN KEY(topic_id, branch) REFERENCES branches(topic_id, branch)
);
CREATE TABLE IF NOT EXISTS feed(
 topic_id TEXT,
 branch TEXT,
 version INTEGER NOT NULL,
 event_id INTEGER NOT NULL,
 PRIMARY KEY(topic_id, branch, version),
 UNIQUE(topic_id, branch, event_id),
 FOREIGN KEY(topic_id, branch) REFERENCES branches(topic_id, branch),
 FOREIGN KEY(topic_id, event_id) REFERENCES events(topic_id, event_id)
);
CREATE TABLE IF NOT EXISTS assignments(
 topic_id TEXT REFERENCES topics,
 subject TEXT NOT NULL,
 assignee TEXT NOT NULL,
 event_id INTEGER NOT NULL,
 PRIMARY KEY(topic_id, subject),
 FOREIGN KEY(topic_id, event_id) REFERENCES events(topic_id, event_id)
);
CREATE TABLE IF NOT EXISTS client_cursors(
 topic_id TEXT,
 client TEXT,
 session_id TEXT,
 version INTEGER NOT NULL,
 PRIMARY KEY(topic_id, client, session_id),
 FOREIGN KEY(topic_id, client) REFERENCES branches(topic_id, branch)
);
CREATE TRIGGER IF NOT EXISTS preserve_update BEFORE UPDATE ON events BEGIN
 SELECT RAISE(ABORT, 'immutable');
END;
CREATE TRIGGER IF NOT EXISTS preserve_delete BEFORE DELETE ON events BEGIN
 SELECT RAISE(ABORT, 'immutable');
END;
PRAGMA user_version=1;
COMMIT;
