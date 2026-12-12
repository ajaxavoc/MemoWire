"""Local project chats backed by indexed records and source status."""
import json
import re

from fastapi import APIRouter, HTTPException
from pydantic import Field

from .models import Chat, Model
from .store import bump, encode, now, uid


class Question(Model):
    text: str = Field(min_length=1, max_length=4000)
    source_id: str | None = None


def answer(db, question):
    source = question.source_id
    if source and not db.execute("SELECT 1 FROM sources WHERE id=?", (source,)).fetchone():
        raise HTTPException(404, "Источник не найден")
    if re.fullmatch(r"(?:покажи\s+)?(?:статус|прогресс)(?:\s+(?:разбора|источников|анализа))?[?!. ]*",
                    question.text, re.I):
        labels = {"queued":"в очереди", "parsing":"идёт разбор", "done":"готово", "error":"ошибка"}
        rows = db.execute("SELECT name,status,progress FROM sources WHERE (? IS NULL OR id=?) ORDER BY created",
                          (source, source))
        lines = [f"{name} — {labels.get(status, status)} ({progress}%)" for name, status, progress in rows]
        return "\n".join(lines) or "В проекте пока нет источников.", []

    field = None
    query = question.text
    for pattern, key in [(r"\b(?:х[эе]ш|sha[ -]?256)\b", "sha"), (r"\bразмер\b", "size")]:
        if re.search(pattern, query, re.I):
            field = key
            query = re.sub(pattern, " ", query, flags=re.I)
            break
    ignore = {"найди", "найти", "покажи", "запись", "записи", "файл", "файла", "где", "лежит",
              "у", "какой", "сведения", "про", "что", "известно", "событие", "по", "об", "пожалуйста"}
    words = [w for w in re.findall(r"\w+", query.casefold()) if w not in ignore][:16]
    if not words:
        return "Укажите имя файла, хост или идентификатор записи.", []
    expr = " AND ".join('"' + w + '"' for w in words)
    rows = db.execute(
        """SELECT o.id,o.source,s.name AS source_name,o.t,o.name,o.host,o.time,
                  json_extract(o.data,'$.path') AS path,json_extract(o.data,'$.eid') AS eid,
                  json_extract(o.data,'$.sha') AS sha,json_extract(o.data,'$.size') AS size
           FROM search JOIN objects o ON o.id=search.id JOIN sources s ON s.id=o.source
           WHERE search MATCH ? AND s.status='done' AND (? IS NULL OR o.source=?)
             AND (s.type,o.t) IN (('log','evt'),('disk','file'),('mem','module'))
             AND (? IS NULL OR
                  (?='sha' AND json_type(o.data,'$.sha')='text') OR
                  (?='size' AND json_type(o.data,'$.size')='integer'))
           ORDER BY rank,o.id LIMIT 6""", (expr, source, source, field, field, field)
    ).fetchall()
    if not rows:
        return "В разобранных источниках по этому запросу записей не найдено.", []
    refs = []
    for row in rows[:5]:
        name = f"Event ID {row['eid']}" if row["eid"] is not None else row["name"]
        label = " · ".join(str(v) for v in (row["source_name"], row["path"] or name, row["host"], row["time"]) if v)
        if field == "sha":
            label += f" · SHA-256: {row['sha']}"
        elif field == "size":
            label += f" · {row['size']} байт"
        refs.append(dict(id=row["id"], source_id=row["source"], label=label))
    return ("Первые пять найденных записей:" if len(rows) > 5 else "Найденные записи:"), refs


def chat_router(store):
    router = APIRouter(prefix="/projects/{p}/chats")

    def require_chat(db, cid):
        if not db.execute("SELECT 1 FROM chats WHERE id=?", (cid,)).fetchone():
            raise HTTPException(404, "Чат не найден")

    @router.get("")
    def chats(p: str):
        with store.case(p) as db:
            return [dict(row) for row in db.execute("SELECT id,title FROM chats ORDER BY created_at DESC,id")]

    @router.post("", status_code=201)
    def new_chat(p: str, body: Chat):
        cid = uid()
        with store.case(p) as db:
            db.execute("INSERT INTO chats(id,title,created_at) VALUES(?,?,?)", (cid, body.title, now()))
            bump(db)
        return {"id": cid, "title": body.title}

    @router.get("/{cid}")
    def history(p: str, cid: str):
        with store.case(p) as db:
            require_chat(db, cid)
            rows = db.execute("SELECT role,text,response FROM messages WHERE chat=? ORDER BY id", (cid,))
            return [dict(role=r["role"], text=r["text"], refs=(json.loads(r["response"] or "null") or {}).get("records", []))
                    for r in rows]

    @router.post("/{cid}/messages")
    def send(p: str, cid: str, body: Question):
        with store.case(p) as db:
            require_chat(db, cid)
            reply, refs = answer(db, body)
            db.execute("""UPDATE chats SET title=? WHERE id=? AND title='Новый чат'
                          AND NOT EXISTS(SELECT 1 FROM messages WHERE chat=?)""", (body.text[:60], cid, cid))
            db.executemany("""INSERT INTO messages(chat,role,text,context,response,attachments,created_at)
                              VALUES(?,?,?,?,?,'[]',?)""", [
                (cid, "user", body.text, body.source_id, None, now()),
                (cid, "assistant", reply, body.source_id, encode({"records":refs}), now())
            ])
            bump(db)
        return {"text":reply, "refs":refs}

    @router.delete("/{cid}")
    def delete(p: str, cid: str):
        with store.case(p) as db:
            if not db.execute("DELETE FROM chats WHERE id=?", (cid,)).rowcount:
                raise HTTPException(404, "Чат не найден")
            bump(db)
        return {"deleted":cid}

    return router
