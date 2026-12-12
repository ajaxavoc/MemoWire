"""Single-service case catalogue. Callers acquire the service lock for case lifecycles."""

import hashlib
import json
import os
import shutil
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from fastapi import HTTPException


def now():
    return datetime.now(timezone.utc).isoformat()


def uid():
    return uuid.uuid4().hex


def encode(value):
    return json.dumps(value, ensure_ascii=False, default=str, separators=(",", ":"))


@contextmanager
def connection(path, create=False):
    db = sqlite3.connect(
        path if create else path.as_uri() + "?mode=rw", uri=not create, timeout=20
    )
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA secure_delete=ON")
        with db:
            yield db
    finally:
        db.close()


FINDINGS_TABLE = """CREATE TABLE findings(
    id TEXT PRIMARY KEY, object_id TEXT NOT NULL REFERENCES objects ON DELETE CASCADE,
    note TEXT, created_at TEXT, second_id TEXT REFERENCES objects ON DELETE CASCADE,
    CHECK(second_id IS NULL OR object_id != second_id))"""
SINGLE_INDEX = "CREATE UNIQUE INDEX one_finding ON findings(object_id) WHERE second_id IS NULL"
PAIR_INDEX = """CREATE UNIQUE INDEX one_pair ON findings(min(object_id,second_id),max(object_id,second_id))
                WHERE second_id IS NOT NULL"""

SCHEMA = f"""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS meta(version INTEGER NOT NULL);
INSERT INTO meta SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM meta);
CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY,type TEXT,name TEXT,path TEXT,owned INTEGER,sha256 TEXT,status TEXT,progress INTEGER,error TEXT,host TEXT,created TEXT);
CREATE TABLE IF NOT EXISTS objects(id TEXT PRIMARY KEY,source TEXT REFERENCES sources ON DELETE CASCADE,t TEXT,name TEXT,pid INTEGER,host TEXT,time TEXT,dir TEXT,guid TEXT,data TEXT NOT NULL,raw TEXT);
CREATE INDEX IF NOT EXISTS o_source ON objects(source,t,dir);
CREATE INDEX IF NOT EXISTS o_time ON objects(time,id);
CREATE INDEX IF NOT EXISTS o_pid ON objects(host,pid);
CREATE INDEX IF NOT EXISTS o_guid ON objects(guid);
CREATE INDEX IF NOT EXISTS o_name ON objects(name COLLATE NOCASE);
CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(id UNINDEXED,body);
CREATE TRIGGER IF NOT EXISTS od AFTER DELETE ON objects BEGIN DELETE FROM search WHERE rowid=old.rowid; END;
CREATE TABLE IF NOT EXISTS edges(a TEXT REFERENCES objects ON DELETE CASCADE,b TEXT REFERENCES objects ON DELETE CASCADE,role TEXT, PRIMARY KEY(a,b,role));
CREATE INDEX IF NOT EXISTS e_back ON edges(b);
{FINDINGS_TABLE};
{SINGLE_INDEX};
{PAIR_INDEX};
CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,title TEXT,draft TEXT,last_artifact TEXT,created_at TEXT);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY,chat TEXT REFERENCES chats ON DELETE CASCADE,role TEXT,text TEXT,context TEXT,attachments TEXT,response TEXT,created_at TEXT);
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY,kind TEXT,title TEXT,text TEXT,action TEXT,read INTEGER DEFAULT 0,created_at TEXT);
CREATE TABLE IF NOT EXISTS custody(id INTEGER PRIMARY KEY,time TEXT,action TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,type TEXT,data TEXT);
PRAGMA user_version=3;
"""


def migrate(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version in (1, 2):
        db.execute("BEGIN IMMEDIATE")
    if version == 1:
        cols = {r[1] for r in db.execute("PRAGMA table_info(notifications)")}
        if "created_at" not in cols:
            db.execute("ALTER TABLE notifications ADD COLUMN created_at TEXT")
    if version in (1, 2):
        db.execute("ALTER TABLE findings RENAME TO old_findings")
        db.execute(FINDINGS_TABLE)
        db.execute("INSERT INTO findings(id,object_id,note,created_at) SELECT id,object_id,note,created_at FROM old_findings")
        db.execute("DROP TABLE old_findings")
        db.execute(SINGLE_INDEX)
        db.execute(PAIR_INDEX)
        db.execute("PRAGMA user_version=3")
    elif version != 3:
        raise RuntimeError(f"Unsupported case database version {version}")


def event(db, kind, data):
    db.execute("INSERT INTO events(type,data) VALUES(?,?)", (kind, encode(data)))


def custody(db, action, **details):
    db.execute(
        "INSERT INTO custody(time,action,detail) VALUES(?,?,?)",
        (now(), action, encode(details)),
    )


def notify(db, kind, title, text, action):
    db.execute(
        "INSERT INTO notifications(kind,title,text,action,created_at) VALUES(?,?,?,?,?)",
        (kind, title, text, encode(action), now()),
    )


def bump(db):
    db.execute("UPDATE meta SET version=version+1")


class Store:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = RLock()
        self.case_locks = {}
        self.registry = self.root / "catalog.sqlite"
        with connection(self.registry, True) as db:
            db.executescript("""PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,name TEXT,favorite INTEGER DEFAULT 0,last_opened_at TEXT,revision INTEGER DEFAULT 1,state TEXT DEFAULT 'active',bytes INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);""")

    def folder(self, p):
        if (
            not isinstance(p, str)
            or len(p) != 32
            or any(c not in "0123456789abcdef" for c in p)
        ):
            raise HTTPException(404, "Проект не найден")
        return self.root / p

    def require(self, p):
        self.folder(p)
        with connection(self.registry) as db:
            row = db.execute(
                "SELECT * FROM projects WHERE id=? AND state='active'", (p,)
            ).fetchone()
        if not row:
            raise HTTPException(404, "Проект не найден")
        return dict(row)

    @contextmanager
    def case(self, p):
        self.require(p)
        with self.case_locks.setdefault(p, RLock()):
            self.require(p)
            with connection(self.folder(p) / "case.sqlite") as db:
                yield db

    def info(self, p):
        with self.lock:
            return self.project_details(self.require(p))

    def project_details(self, result):
        # Caller holds the catalogue lock and has already selected an active row.
        p = result["id"]
        with self.case_locks.setdefault(p, RLock()), connection(self.folder(p) / "case.sqlite") as db:
            result["version"] = (
                f"{result['revision']}-{db.execute('SELECT version FROM meta').fetchone()[0]}"
            )
            result["sources"] = [
                dict(r)
                for r in db.execute(
                    "SELECT id,type,name,status,progress,sha256,error, "
                    "(SELECT COUNT(*) FROM objects WHERE source=sources.id AND t=CASE sources.type WHEN 'disk' THEN 'file' WHEN 'mem' THEN 'module' ELSE 'evt' END) AS records "
                    "FROM sources ORDER BY created"
                )
            ]
        result["favorite"] = bool(result["favorite"])
        return {
            k: v for k, v in result.items() if k not in {"state", "bytes", "revision"}
        }

    def create(self, name):
        p = uid()
        folder = self.folder(p)
        folder.mkdir()
        try:
            with connection(folder / "case.sqlite", True) as db:
                db.executescript(SCHEMA)
            with connection(self.registry) as db:
                db.execute(
                    "INSERT INTO projects(id,name,last_opened_at) VALUES(?,?,?)",
                    (p, name, now()),
                )
        except BaseException:
            shutil.rmtree(folder)
            raise
        return self.info(p)

    def finish_delete(self, p):
        with self.case_locks.setdefault(p, RLock()):
            self._purge(p)
        self.case_locks.pop(p, None)

    def _purge(self, p):
        folder = self.folder(p)
        with connection(self.registry) as db:
            row = db.execute(
                "SELECT * FROM projects WHERE id=? AND state IN ('deleting','purged')",
                (p,),
            ).fetchone()
            if not row:
                return
            case = folder / "case.sqlite"
            if row["state"] == "deleting" and case.exists():
                with connection(case) as evidence:
                    for table in (
                        "messages",
                        "chats",
                        "findings",
                        "notifications",
                        "sources",
                        "custody",
                        "events",
                        "edges",
                        "objects",
                        "search",
                    ):
                        evidence.execute("DELETE FROM " + table)
                    evidence.commit()
                    evidence.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    evidence.execute("VACUUM")
            db.execute("UPDATE projects SET state='purged' WHERE id=?", (p,))
            db.commit()
            if folder.exists():
                shutil.rmtree(folder)
            audit = self.root / "audit.log"
            # A pending catalogue row is the recovery journal; replay is idempotent.
            seen = False
            if audit.exists():
                with audit.open(encoding="utf8", errors="replace") as f:
                    for line in f:
                        try:
                            seen |= json.loads(line)["id"] == p
                        except (ValueError, KeyError):
                            continue
            if not seen:
                torn = False
                if audit.exists() and audit.stat().st_size:
                    with audit.open("rb") as tail:
                        tail.seek(-1, 2)
                        torn = tail.read() != b"\n"
                with audit.open("a", encoding="utf8") as f:
                    if torn:
                        f.write("\n")
                    f.write(
                        encode(
                            dict(id=p, name=row["name"], time=now(), actor="local-user")
                        )
                        + "\n"
                    )
                    f.flush()
                    os.fsync(f.fileno())
            db.execute("DELETE FROM projects WHERE id=?", (p,))

    def pending(self):
        with connection(self.registry) as db:
            return [
                r[0]
                for r in db.execute(
                    "SELECT id FROM projects WHERE state IN ('deleting','purged')"
                )
            ]

    def settings(self):
        with connection(self.registry) as db:
            return {
                "timezone": "Asia/Almaty",
                "provider": "extractive",
                "model": "",
                "language": "ru",
                "paths": {},
                **{
                    r[0]: json.loads(r[1]) for r in db.execute("SELECT * FROM settings")
                },
            }


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
