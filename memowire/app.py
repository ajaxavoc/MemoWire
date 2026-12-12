import json
import os
import shutil
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import aiosqlite
from fastapi import APIRouter, FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .memo import chat_router
from .jobs import Jobs
from . import contracts, models
from .store import Store, connection, migrate, now, uid, bump, custody, encode

BASE = Path(__file__).resolve().parent.parent


def file_lock(root):
    f = (root / "service.lock").open("a+b")
    try:
        if os.name == "nt":
            import msvcrt

            if f.tell() == 0:
                f.write(b"0")
                f.flush()
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise RuntimeError("Хранилище уже открыто другим сервером")
    return f


def has_sha256(hashes, expected):
    if not isinstance(hashes, str):
        return False
    for item in hashes.split(","):
        algorithm, _, digest = item.partition("=")
        if algorithm.strip().upper() == "SHA256" and digest.strip().lower() == expected:
            return True
    return False


def process_starts(db, event):
    provider = str(event.get("provider") or "").casefold()
    channel = str(event.get("channel") or "").casefold()
    if (event.get("eid") != 3 or not event.get("host") or
            (provider != "microsoft-windows-sysmon" and channel != "microsoft-windows-sysmon/operational")):
        return []
    try:
        guid = UUID(str(dict(event["fields"]).get("ProcessGuid")))
    except ValueError:
        return []
    if guid.int == 0:
        return []
    rows = db.execute(
        """SELECT e.id, e.source AS source_id, s.name AS source_name,
                  p.name, p.pid, e.time
           FROM objects p JOIN edges link ON link.a=p.id AND link.role='src'
           JOIN objects e ON e.id=link.b AND e.t='evt'
           JOIN sources s ON s.id=e.source AND s.status='done'
           WHERE p.t='proc' AND p.host=? COLLATE NOCASE
             AND p.guid COLLATE NOCASE IN (?, ?) AND e.source=p.source
             AND json_extract(e.data,'$.eid')=1
             AND (lower(json_extract(e.data,'$.provider'))='microsoft-windows-sysmon'
                  OR lower(json_extract(e.data,'$.channel'))='microsoft-windows-sysmon/operational')
           ORDER BY e.time, e.id""",
        (event["host"], str(guid), "{" + str(guid) + "}"),
    )
    return [dict(row) for row in rows]


def create_app(root=None, *, hostnames=("127.0.0.1", "localhost", "::1")):
    root = (
        root
        or os.environ.get("MEMOWIRE_HOME")
        or Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local/share"))
        / "MemoWire"
    )
    store = Store(root)
    jobs = Jobs(store)

    @asynccontextmanager
    async def lifespan(app):
        lock = file_lock(store.root)
        try:
            with connection(store.registry) as db:
                for (project_id,) in db.execute("SELECT id FROM projects WHERE state='active'"):
                    with store.case(project_id) as case:
                        migrate(case)
                        pending = case.execute(
                            "SELECT id FROM sources WHERE status IN ('queued','parsing')"
                        ).fetchall()
                        for (sid,) in pending:
                            case.execute("DELETE FROM objects WHERE source=?", (sid,))
                            case.execute("UPDATE sources SET status='queued',progress=0,sha256=NULL WHERE id=?", (sid,))
                            jobs.queue.put((project_id, sid))
            jobs.thread.start()
            yield
        finally:
            jobs.stop.set()
            with store.lock:
                jobs.cancel()
            if jobs.thread.is_alive():
                jobs.thread.join()
            lock.close()

    app = FastAPI(
        title="MemoWire",
        version="1.0",
        lifespan=lifespan,
        openapi_url="/api/v1/openapi.json",
        docs_url=None,
        redoc_url=None,
    )
    app.state.store = store
    def allowed(headers):
        host = headers.get("host", "").lower()
        origin = headers.get("origin")
        try:
            hostname = urlsplit("//" + host).hostname
        except ValueError:
            return False
        return hostname in hostnames and (
            not origin or origin in {"http://" + host, "https://" + host}
        )

    @app.middleware("http")
    async def local(req, next_call):
        if not allowed(req.headers):
            return JSONResponse(
                {"detail": "Запрос разрешён только с локального интерфейса"}, 403
            )
        resp = await next_call(req)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/", include_in_schema=False)
    def ui():
        return FileResponse(BASE / "web/MemoWire.html", media_type="text/html")

    app.mount("/assets", StaticFiles(directory=BASE / "web"), name="assets")

    r = APIRouter(prefix="/api/v1")

    @r.get("/health")
    def health():
        return {
            "status": "ok",
            "version": 1,
            "instance": os.environ.get("MEMOWIRE_INSTANCE"),
        }

    @r.get("/projects", response_model=list[contracts.ProjectView])
    def projects(favorite: bool | None = None):
        with store.lock, connection(store.registry) as db:
            return [
                store.project_details(dict(x))
                for x in db.execute(
                    "SELECT * FROM projects WHERE state='active' AND (? IS NULL OR favorite=?) ORDER BY last_opened_at DESC",
                    (favorite, favorite),
                )
            ]

    @r.post("/projects", status_code=201, response_model=contracts.ProjectView)
    def create(body: models.Project):
        with store.lock:
            return store.create(body.name)

    @r.get("/projects/{p}", response_model=contracts.ProjectView)
    def project(p: str):
        with store.lock:
            return store.info(p)

    @r.post("/projects/{p}/open", response_model=contracts.ProjectView)
    def opened(p: str):
        with store.lock:
            store.require(p)
            with connection(store.registry) as db:
                db.execute("UPDATE projects SET last_opened_at=?, revision=revision+1 WHERE id=?", (now(), p))
            return store.info(p)

    @r.post("/projects/{p}/sources", status_code=202)
    def add_source(p: str, file: UploadFile):
        store.require(p)
        name = (file.filename or "").replace(chr(92), "/").split("/")[-1]
        ext = Path(name).suffix.lower()
        if ext in {".img", ".dd", ".e01", ".vhd"}:
            kind = "disk"
        elif ext in {".dmp", ".mdmp"}:
            kind = "mem"
        elif ext in {".evtx", ".xml", ".jsonl", ".ndjson", ".csv"}:
            kind = "log"
        else:
            raise HTTPException(422, "Выберите журнал EVTX, XML, JSONL, NDJSON, CSV или образ IMG/DD/E01/VHD, либо MiniDump DMP/MDMP")
        sid = uid()
        folder = store.folder(p) / "imports" / sid
        folder.mkdir(parents=True)
        path = folder / ("evidence" + ext)
        try:
            with path.open("xb") as output:
                shutil.copyfileobj(file.file, output, length=1024 * 1024)
            with store.case(p) as db:
                db.execute(
                    "INSERT INTO sources(id,type,name,path,owned,status,progress,created) "
                    "VALUES(?,?,?,?,1,'queued',0,?)", (sid, kind, name, str(path), now())
                )
                custody(db, "import", id=sid, name=name)
                bump(db)
        except BaseException:
            shutil.rmtree(folder)
            raise
        jobs.queue.put((p, sid))
        return {"id": sid}

    @r.get("/projects/{p}/sources/{sid}/files")
    def disk_files(p: str, sid: str, offset: int = Query(0, ge=0, le=2**31-1),
                   limit: int = Query(50, ge=1, le=200), directory: str | None = None, search: str = ""):
        with store.case(p) as db:
            source = db.execute("SELECT status FROM sources WHERE id=? AND type='disk'", (sid,)).fetchone()
            if source is None:
                raise HTTPException(404, "Образ не найден")
            if source["status"] != "done":
                raise HTTPException(409, "Разбор образа не завершён")
            rows = db.execute(
                """SELECT id, json_extract(data,'$.path') AS path, json_extract(data,'$.type') AS type,
                          json_extract(data,'$.size') AS size, json_extract(data,'$.sha') AS sha256,
                          json_extract(data,'$.times') AS times
                   FROM objects WHERE source=? AND t='file' AND (? IS NULL OR dir=?)
                         AND (?='' OR instr(lower(json_extract(data,'$.path')), lower(?))>0)
                   ORDER BY dir, name, id LIMIT ? OFFSET ?""",
                (sid, directory, directory, search, search, limit + 1, offset),
            ).fetchall()
            volumes = [row[0] for row in db.execute(
                "SELECT DISTINCT dir FROM objects WHERE source=? AND t='file' AND instr(dir, char(92))=0 ORDER BY dir",
                (sid,),
            )] if directory == "" else []
            return {"volumes": volumes, "items": [dict(row, times=json.loads(row["times"] or "[]")) for row in rows[:limit]],
                    "next_offset": offset + limit if len(rows) > limit else None}

    @r.get("/projects/{p}/sources/{sid}/modules")
    def memory_modules(p: str, sid: str, offset: int = Query(0, ge=0, le=2**31-1),
                       limit: int = Query(50, ge=1, le=200)):
        with store.case(p) as db:
            source = db.execute("SELECT status FROM sources WHERE id=? AND type='mem'", (sid,)).fetchone()
            if source is None:
                raise HTTPException(404, "Дамп не найден")
            if source["status"] != "done":
                raise HTTPException(409, "Разбор дампа не завершён")
            rows = db.execute(
                """SELECT json_extract(data,'$.path') AS path, json_extract(data,'$.base') AS base,
                          json_extract(data,'$.size') AS size FROM objects
                   WHERE source=? AND t='module' ORDER BY base, id LIMIT ? OFFSET ?""",
                (sid, limit + 1, offset),
            ).fetchall()
            return {"items": [dict(row) for row in rows[:limit]],
                    "next_offset": offset + limit if len(rows) > limit else None}

    @r.get("/projects/{p}/sources/{sid}/files/{fid}/starts")
    def file_starts(p: str, sid: str, fid: str, offset: int = Query(0, ge=0, le=2**31-1),
                    limit: int = Query(50, ge=1, le=200)):
        with store.case(p) as db:
            row = db.execute(
                """SELECT json_extract(o.data,'$.sha') AS sha FROM objects o
                   JOIN sources s ON s.id=o.source
                   WHERE o.id=? AND o.source=? AND o.t='file' AND s.type='disk'
                     AND s.status='done' AND json_extract(o.data,'$.type')='file'""",
                (fid, sid),
            ).fetchone()
            if not row or not row["sha"]:
                raise HTTPException(404, "Файл с SHA-256 не найден")
            db.create_function("has_sha256", 2, has_sha256, deterministic=True)
            return event_page(db, None, 1, limit, offset, file_hash=row["sha"])

    def event_query(sid, eid, file_hash=None, *, include_evidence=False):
        where = ["o.t='evt'", "s.status='done'"]
        args = []
        if file_hash is not None:
            where.extend([
                "s.type='log'",
                """(lower(json_extract(o.data,'$.provider'))='microsoft-windows-sysmon'
                     OR lower(json_extract(o.data,'$.channel'))='microsoft-windows-sysmon/operational')""",
                """EXISTS (SELECT 1 FROM json_each(o.data,'$.fields') field
                           WHERE json_extract(field.value,'$[0]')='Hashes'
                             AND has_sha256(json_extract(field.value,'$[1]'), ?))""",
            ])
            args.append(file_hash)
        elif sid is None:
            where.append("o.time IS NOT NULL")
        else:
            where.append("o.source=?")
            args.append(sid)
        if eid is not None:
            where.append("json_extract(o.data,'$.eid')=?")
            args.append(eid)
        order = "o.time, o.id" if sid is None else "o.time DESC, o.id"
        evidence = ", s.sha256 AS source_sha256, o.raw AS raw" if include_evidence else ""
        sql = f"""SELECT o.id, o.time, o.host, o.source AS source_id, s.name AS source_name,
                         json_extract(o.data,'$.eid') AS eid,
                         json_extract(o.data,'$.provider') AS provider {evidence}
                  FROM objects o JOIN sources s ON s.id=o.source
                  WHERE {' AND '.join(where)} ORDER BY {order}"""
        return sql, args

    def event_page(db, sid, eid, limit, offset, file_hash=None):
        sql, args = event_query(sid, eid, file_hash)
        rows = db.execute(sql + " LIMIT ? OFFSET ?", (*args, limit + 1, offset)).fetchall()
        return {"items": [dict(row) for row in rows[:limit]],
                "next_offset": offset + limit if len(rows) > limit else None}

    @r.get("/projects/{p}/timeline")
    def timeline(p: str, offset: int = Query(0, ge=0, le=2**31-1),
                 limit: int = Query(50, ge=1, le=200), eid: int | None = None):
        with store.case(p) as db:
            return event_page(db, None, eid, limit, offset)

    @r.get("/projects/{p}/timeline/export")
    def export_timeline(p: str, eid: int | None = None):
        store.require(p)
        uri = (store.folder(p) / "case.sqlite").as_uri() + "?mode=ro"
        sql, args = event_query(None, eid, include_evidence=True)

        async def lines():
            async with aiosqlite.connect(uri, uri=True) as db:
                db.row_factory = aiosqlite.Row
                async with db.execute(sql, args) as cursor:
                    async for row in cursor:
                        yield (encode({"project_id": p, **dict(row)}) + "\n").encode("utf-8")

        return StreamingResponse(
            lines(), media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="memowire-{p}-timeline.jsonl"'},
        )

    @r.get("/projects/{p}/sources/{sid}/events")
    def source_events(p: str, sid: str, offset: int = Query(0, ge=0, le=2**31-1),
                      limit: int = Query(50, ge=1, le=200), eid: int | None = None):
        with store.case(p) as db:
            source = db.execute("SELECT status FROM sources WHERE id=?", (sid,)).fetchone()
            if source is None:
                raise HTTPException(404, "Источник не найден")
            if source["status"] != "done":
                raise HTTPException(409, "Разбор источника не завершён")
            return event_page(db, sid, eid, limit, offset)

    def comparison_kind(db, sid):
        row = db.execute("SELECT type,status FROM sources WHERE id=?", (sid,)).fetchone()
        if not row:
            raise HTTPException(404, "Источник не найден")
        if row["status"] != "done":
            raise HTTPException(409, "Разбор источника не завершён")
        return {"log": "evt", "mem": "module", "disk": "file"}[row["type"]]

    @r.get("/projects/{p}/sources/{sid}/compare")
    def comparison_records(p: str, sid: str, offset: int = Query(0, ge=0),
                           limit: int = Query(50, ge=1, le=200)):
        with store.case(p) as db:
            kind = comparison_kind(db, sid)
            rows = db.execute(
                """SELECT id,name,time,host,json_extract(data,'$.path') AS path,
                          json_extract(data,'$.eid') AS eid,json_extract(data,'$.fields') AS fields,
                          json_extract(data,'$.times') AS times
                   FROM objects WHERE source=? AND t=? ORDER BY id LIMIT ? OFFSET ?""",
                (sid, kind, limit + 1, offset),
            ).fetchall()
            items = []
            for row in rows[:limit]:
                fields = dict(json.loads(row["fields"] or "[]"))
                path = row["path"] or fields.get("Image") or fields.get("TargetFilename")
                stamp = row["time"]
                time_label = "Время события"
                if kind == "file":
                    stamp = next((g["modified"] for g in json.loads(row["times"] or "[]")
                                  if g.get("attribute") == "$STANDARD_INFORMATION" and g.get("modified")), None)
                    time_label = "Изменение содержимого NTFS"
                label = f"Event ID {row['eid']}" if row["eid"] is not None else row["name"]
                items.append(dict(id=row["id"], label=label, path=path if isinstance(path, str) else None, time=stamp,
                                  time_label=time_label, host=row["host"]))
            return {"items": items, "next_offset": offset + limit if len(rows) > limit else None}

    @r.get("/projects/{p}/sources/{sid}/compare/{oid}")
    def comparison_detail(p: str, sid: str, oid: str):
        with store.case(p) as db:
            kind = comparison_kind(db, sid)
            row = db.execute("SELECT data,raw FROM objects WHERE source=? AND t=? AND id=?",
                             (sid, kind, oid)).fetchone()
            if not row:
                raise HTTPException(404, "Запись не найдена")
            return {"data": json.loads(row["data"]), "raw": row["raw"]}

    def saved_findings(db, *, include_evidence=False):
        evidence = ", o.raw, s.sha256" if include_evidence else ""
        rows = db.execute(
            f"""SELECT f.id, o.id AS object_id, f.note, f.created_at, o.time, o.host,
                       o.name, o.t, json_extract(o.data,'$.eid') AS eid,
                       o.source AS source_id, s.name AS source_name, o.id=f.second_id AS is_second
                       {evidence}
                FROM findings f JOIN objects o ON o.id IN (f.object_id, f.second_id)
                JOIN sources s ON s.id=o.source
                WHERE NOT EXISTS (
                    SELECT 1 FROM objects member JOIN sources src ON src.id=member.source
                    WHERE member.id IN (f.object_id,f.second_id) AND src.status!='done'
                )
                ORDER BY f.created_at DESC, f.id, is_second"""
        )
        items = []
        for row in rows:
            item = dict(row)
            if item.pop("is_second"):
                items[-1]["second"] = item
            else:
                items.append(item)
        return items

    @r.post("/projects/{p}/findings/pair")
    def save_pair(p: str, body: models.ComparisonPair):
        if body.left_id == body.right_id:
            raise HTTPException(422, "Выберите две разные записи")
        with store.case(p) as db:
            ids = (body.left_id, body.right_id)
            found = db.execute(
                """SELECT COUNT(*) FROM objects o JOIN sources s ON s.id=o.source
                   WHERE o.id IN (?,?) AND s.status='done' AND
                   (s.type,o.t) IN (('log','evt'),('mem','module'),('disk','file'))""", ids
            ).fetchone()[0]
            if found != 2:
                raise HTTPException(404, "Запись для сравнения не найдена")
            changed = db.execute(
                """INSERT INTO findings(id,object_id,second_id,note,created_at)
                   VALUES(?,?,?,'',?) ON CONFLICT DO NOTHING""", (uid(), *ids, now())
            )
            if changed.rowcount:
                bump(db)
            row = db.execute(
                "SELECT id FROM findings WHERE (object_id,second_id) IN ((?,?),(?,?))",
                (*ids, *reversed(ids))
            ).fetchone()
            return {"id": row["id"]}

    @r.get("/projects/{p}/findings")
    def findings(p: str):
        with store.case(p) as db:
            return saved_findings(db)

    @r.get("/projects/{p}/findings/report.docx")
    def findings_report(p: str):
        from .report import build_findings_report

        project = store.require(p)
        with store.case(p) as db:
            rows = saved_findings(db, include_evidence=True)
        return Response(
            build_findings_report(project, rows),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="memowire-{p}-findings.docx"'},
        )

    @r.post("/projects/{p}/sources/{sid}/findings")
    def save_finding(p: str, sid: str, body: models.Finding):
        with store.case(p) as db:
            record = db.execute(
                """SELECT o.id FROM objects o JOIN sources s ON s.id=o.source
                   WHERE o.id=? AND o.source=? AND o.t='evt' AND s.status='done'""",
                (body.object_id, sid),
            ).fetchone()
            if record is None:
                raise HTTPException(404, "Запись не найдена")
            db.execute(
                """INSERT INTO findings(id,object_id,note,created_at) VALUES(?,?,?,?)
                   ON CONFLICT(object_id) WHERE second_id IS NULL DO UPDATE SET note=excluded.note""",
                (uid(), body.object_id, body.note, now()),
            )
            bump(db)
            return dict(db.execute("SELECT * FROM findings WHERE object_id=? AND second_id IS NULL", (body.object_id,)).fetchone())

    @r.patch("/projects/{p}/findings/{fid}")
    def update_finding_note(p: str, fid: str, body: models.FindingNote):
        with store.case(p) as db:
            changed = db.execute("UPDATE findings SET note=? WHERE id=?", (body.note, fid))
            if not changed.rowcount:
                raise HTTPException(404, "Находка не найдена")
            bump(db)
            return {"note": body.note}

    @r.delete("/projects/{p}/findings/{fid}")
    def remove_finding(p: str, fid: str):
        with store.case(p) as db:
            if not db.execute("DELETE FROM findings WHERE id=?", (fid,)).rowcount:
                raise HTTPException(404, "Находка не найдена")
            bump(db)
            return {"deleted": fid}

    @r.get("/projects/{p}/sources/{sid}/events/{oid}/raw")
    def raw_event(p: str, sid: str, oid: str):
        with store.case(p) as db:
            row = db.execute(
                """SELECT raw, data, f.note FROM objects JOIN sources ON sources.id=objects.source
                   LEFT JOIN findings f ON f.object_id=objects.id AND f.second_id IS NULL
                   WHERE objects.id=? AND source=? AND t='evt' AND sources.status='done'""",
                (oid, sid),
            ).fetchone()
            if row is None:
                raise HTTPException(404, "Запись не найдена")
            event = json.loads(row["data"])
            return {"raw": row["raw"], "note": row["note"], "process_starts": process_starts(db, event)}

    r.include_router(chat_router(store))
    app.include_router(r)
    return app
