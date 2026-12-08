import hashlib
import logging
import subprocess
import sys
import os
import queue
import threading
from pathlib import Path
from .store import connection, bump, event, custody, notify
from .ingest import Writer, logrows, reconcile

logger = logging.getLogger("uvicorn.error")


def enqueue_progress(db, sid, pct, n=0):
    db.execute("UPDATE sources SET progress=? WHERE id=?", (pct, sid))
    event(db, "source.progress", dict(id=sid, progress=pct, records=n))


def parse_case(folder, sid):
    with connection(Path(folder) / "case.sqlite") as db:
        s = dict(db.execute("SELECT * FROM sources WHERE id=?", (sid,)).fetchone())
        path = Path(s["path"])
        try:
            db.execute("UPDATE sources SET status='parsing' WHERE id=?", (sid,))
            db.commit()
            stat = path.stat()
            digest = hashlib.sha256()
            consumed = 0
            previous = -1
            with path.open("rb") as stream:
                while block := stream.read(4 * 1024 * 1024):
                    digest.update(block)
                    consumed += len(block)
                    percent = consumed * 35 // max(stat.st_size, 1)
                    if percent != previous:
                        enqueue_progress(db, sid, percent)
                        db.commit()
                        previous = percent
            db.execute("UPDATE sources SET sha256=?,progress=35 WHERE id=?", (digest.hexdigest(), sid))
            custody(db, "hash", id=sid, sha256=digest.hexdigest(), bytes=consumed)
            db.commit()
            writer = Writer(db, sid)
            if s["type"] == "disk":
                from .disk import index_disk

                count = index_disk(writer, path, db.commit)
            elif s["type"] == "mem":
                from .minidump import index_modules

                count = index_modules(writer, path, db.commit)
            else:
                count = 0
                for count, (record, raw) in enumerate(logrows(path), 1):
                    writer.log(record, raw, count)
                    if count % 1000 == 0:
                        db.commit()
                if not count:
                    raise ValueError("Журнал не содержит записей")
            current = path.stat()
            if (current.st_size, current.st_mtime_ns) != (stat.st_size, stat.st_mtime_ns):
                raise ValueError("Источник изменился во время разбора")
            reconcile(db)
            db.execute(
                "UPDATE sources SET status='done',progress=100 WHERE id=?", (sid,)
            )
            custody(db, "completed", id=sid, records=count)
            event(db, "source.done", dict(id=sid, progress=100))
            notify(
                db,
                "parse",
                "Разбор завершён",
                s["name"],
                {"v": s["type"], "source": sid},
            )
        except Exception as ex:
            db.rollback()
            db.execute("DELETE FROM objects WHERE source=?", (sid,))
            msg = f"{type(ex).__name__}: {ex}"
            db.execute(
                "UPDATE sources SET status='error',error=? WHERE id=?", (msg, sid)
            )
            custody(db, "error", id=sid, error=msg)
            event(db, "source.error", dict(id=sid, error=msg))
            notify(db, "parse", "Ошибка разбора", msg, {"v": s["type"], "source": sid})
        bump(db)


def worker(folder, sid):
    # The parent owns the write end. EOF also terminates us if the desktop crashes.
    def watch_parent():
        os.read(0, 1)
        os._exit(1)

    threading.Thread(target=watch_parent, daemon=True).start()
    parse_case(folder, sid)


def launch_worker(folder, sid):
    args = [sys.executable]
    if not getattr(sys, "frozen", False):
        args.extend(["-X", "utf8", "-B", str(Path(__file__).resolve().parents[1] / "run.py")])
    return subprocess.Popen(
        [*args, "--parse-source", str(folder), sid],
        stdin=subprocess.PIPE,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


class Jobs:
    def __init__(self, store):
        self.store = store
        self.queue = queue.Queue()
        self.current = None
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        while not self.stop.is_set():
            try:
                p, s = self.queue.get(timeout=0.15)
            except queue.Empty:
                continue
            try:
                self.process(p, s)
            except Exception as ex:
                logger.exception("Source worker failed: project=%s source=%s", p, s)
                try:
                    self.record_failure(p, s, ex)
                except Exception:
                    logger.exception("Could not record source failure: %s", s)

    def process(self, p, s):
        with self.store.lock:
            if self.stop.is_set() or not self.store.folder(p).is_dir():
                return
            with self.store.case(p) as db:
                claimed = db.execute(
                    "UPDATE sources SET status='parsing',progress=0,error=NULL WHERE id=? AND status='queued'",
                    (s,),
                ).rowcount
                if not claimed:
                    return
                enqueue_progress(db, s, 0)
            proc = launch_worker(self.store.folder(p), s)
            self.current = (p, s, proc)
        try:
            code = proc.wait()
        finally:
            proc.stdin.close()
        with self.store.lock:
            if self.current is None or self.current[2] is not proc:
                return  # cancelled by shutdown or deletion
            self.current = None
            if code:
                raise RuntimeError(f"Обработчик завершился с кодом {code}")
            with self.store.case(p) as db:
                row = db.execute("SELECT status FROM sources WHERE id=?", (s,)).fetchone()
                if row and row[0] not in ("done", "error"):
                    raise RuntimeError("Обработчик закрылся до сохранения результата")

    def record_failure(self, p, s, ex):
        with self.store.lock:
            if self.stop.is_set() or not self.store.folder(p).is_dir():
                return
            with self.store.case(p) as db:
                msg = f"{type(ex).__name__}: {ex}"
                changed = db.execute(
                    "UPDATE sources SET status='error',error=? WHERE id=? AND status IN ('queued','parsing')",
                    (msg, s),
                ).rowcount
                if changed:
                    db.execute("DELETE FROM objects WHERE source=?", (s,))
                    custody(db, "worker_failed", id=s, error=msg)
                    notify(db, "parse", "Ошибка обработчика", msg, {"source": s})
                    event(db, "source.error", dict(id=s, error=msg))
                    bump(db)

    def cancel(self, p=None, s=None):
        current = self.current
        if current and (p is None or p == current[0]) and (s is None or s == current[1]):
            proc = current[2]
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            self.current = None
