import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import contracts, models
from .store import Store, connection, migrate, now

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


def create_app(root=None, *, hostnames=("127.0.0.1", "localhost", "::1")):
    root = (
        root
        or os.environ.get("MEMOWIRE_HOME")
        or Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local/share"))
        / "MemoWire"
    )
    store = Store(root)

    @asynccontextmanager
    async def lifespan(app):
        lock = file_lock(store.root)
        try:
            with connection(store.registry) as db:
                for (project_id,) in db.execute("SELECT id FROM projects WHERE state='active'"):
                    with store.case(project_id) as case:
                        migrate(case)
            yield
        finally:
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

    app.include_router(r)
    return app
