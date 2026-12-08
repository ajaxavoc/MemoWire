import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
import yaml
from lxml import etree
from .store import encode

RULES = yaml.safe_load(Path(__file__).with_name("rules.yaml").read_text("utf8"))
DEFAULTS = {
    "module": {},
    "proc": dict.fromkeys(
        "name pid ppid host user start end path cmd guid par pn sha file src".split()
    )
    | dict(kids=[], net=[], alr=[], instances=[], files_by_hash=[]),
    "evt": dict.fromkeys("time host channel provider eid rid xml".split())
    | dict(fields=[]),
    "net": dict.fromkeys("time host proc pid proto lo lp re rp dir src".split()),
    "file": dict.fromkeys("name path host type size sha sig mft src".split())
    | dict(times=[], procs=[], evts=[]),
    "alr": dict.fromkeys("rule name source sev time host src rec".split())
    | dict(rel=[], why=[]),
}


def integer(x):
    try:
        return int(x)
    except (ValueError, TypeError):
        return None


def utc(x):
    if not x:
        return None
    try:
        t = datetime.fromisoformat(str(x).replace("Z", "+00:00"))
        return (
            t.replace(tzinfo=t.tzinfo or timezone.utc)
            .astimezone(timezone.utc)
            .isoformat()
        )
    except ValueError:
        try:
            return (
                datetime.strptime(str(x), "%Y-%m-%d %H:%M:%S.%f UTC")
                .replace(tzinfo=timezone.utc)
                .isoformat()
            )
        except ValueError:
            return None


def short(x):
    return hashlib.sha256(str(x).encode()).hexdigest()[:12]


def slug(x):
    return re.sub(r"[^\w.-]+", "-", str(x).casefold()).strip("-") or "unknown"


def edge(db, a, b, role):
    if a and b and a != b:
        db.execute("INSERT OR IGNORE INTO edges VALUES(?,?,?)", (a, b, role))


class Writer:
    def __init__(self, db, source):
        self.db, self.source = db, source

    def put(self, base, t, data, raw, identity=None):
        data = DEFAULTS[t] | data
        oid = base
        identity = identity or base
        existing = self.db.execute(
            "SELECT source,guid FROM objects WHERE id=?", (oid,)
        ).fetchone()
        if existing:
            if tuple(existing) == (self.source, identity):
                return oid
            suffix = (
                slug(data["start"])
                if t == "proc" and data.get("start")
                else short((self.source, identity))
            )
            oid = base + ":" + suffix
            other = self.db.execute(
                "SELECT source,guid FROM objects WHERE id=?", (oid,)
            ).fetchone()
            if other:
                if tuple(other) == (self.source, identity):
                    return oid
                oid += ":" + short((self.source, identity))
                if self.db.execute("SELECT 1 FROM objects WHERE id=?", (oid,)).fetchone():
                    return oid
        obj = dict(data, id=oid, t=t, source_id=self.source)
        name = (
            obj.get("name")
            or (str(obj.get("eid")) if t == "evt" else obj.get("re"))
            or oid
        )
        path = obj.get("path")
        encoded = encode(obj)
        row = self.db.execute(
            "INSERT INTO objects VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (
                oid,
                self.source,
                t,
                name,
                obj.get("pid"),
                obj.get("host"),
                obj.get("time") or obj.get("start"),
                str(PureWindowsPath(path).parent) if path else None,
                identity,
                encoded,
                raw if isinstance(raw, str) else encode(raw),
            ),
        )
        self.db.execute(
            "INSERT INTO search(rowid,id,body) VALUES(?,?,?)",
            (row.lastrowid, oid, encoded),
        )
        return oid

    def log(self, r, raw, index):
        fields = r.get("fields", {})
        if not isinstance(fields, dict):
            raise ValueError("fields must be an object")
        f = fields.get
        host = r.get("host")
        eid = integer(r.get("event_id"))
        rid = r.get("record_id")
        stamp = utc(r.get("time") or f("UtcTime"))
        marker = slug(rid) if rid is not None else self.source + "-" + str(index)
        ev = self.put(
            "evt:" + marker,
            "evt",
            dict(
                time=stamp,
                host=host,
                pid=integer(f("ProcessId")),
                channel=r.get("channel"),
                provider=r.get("provider"),
                eid=eid,
                rid=rid,
                fields=list(fields.items()),
                xml=raw
                if isinstance(raw, str) and raw.lstrip().startswith("<")
                else None,
            ),
            raw,
            identity=str(index),
        )
        if (
            "sysmon"
            not in (str(r.get("provider")) + " " + str(r.get("channel"))).lower()
        ):
            return
        pid = integer(f("ProcessId"))
        image = f("Image")
        guid = f("ProcessGuid")
        if eid == 1 and pid is not None:
            proc = self.put(
                f"proc:{slug(host)}:{pid}",
                "proc",
                dict(
                    name=PureWindowsPath(image).name if image else None,
                    pid=pid,
                    ppid=integer(f("ParentProcessId")),
                    host=host,
                    user=f("User"),
                    start=stamp,
                    path=image,
                    cmd=f("CommandLine"),
                    guid=guid,
                    pn=PureWindowsPath(f("ParentImage")).name
                    if f("ParentImage")
                    else None,
                    sha=dict(
                        x.split("=", 1)
                        for x in str(f("Hashes") or "").split(",")
                        if "=" in x
                    ).get("SHA256"),
                    src=ev,
                    parent_guid=f("ParentProcessGuid"),
                ),
                raw,
                guid or ev,
            )
            edge(self.db, proc, ev, "src")
        if eid == 11 and f("TargetFilename"):
            target = f("TargetFilename")
            fid = self.put(
                "file:" + slug(PureWindowsPath(target).stem),
                "file",
                dict(
                    name=PureWindowsPath(target).name,
                    path=target,
                    host=host,
                    time=utc(f("CreationUtcTime")) or stamp,
                    times=[["Создание", utc(f("CreationUtcTime")), "Sysmon EID 11"]],
                    src=ev,
                ),
                raw,
                ev,
            )
            edge(self.db, fid, ev, "evts")
        if eid == 3:
            outbound = str(f("Initiated")).lower()
            net = self.put(
                "net:" + marker,
                "net",
                dict(
                    time=stamp,
                    host=host,
                    pid=pid,
                    proto=f("Protocol"),
                    lo=f("SourceIp"),
                    lp=integer(f("SourcePort")),
                    re=f("DestinationIp"),
                    rp=integer(f("DestinationPort")),
                    dir={"true": "outbound", "false": "inbound"}.get(outbound),
                    src=ev,
                    process_guid=guid,
                ),
                raw,
                ev,
            )
            for rule in RULES:
                port = integer(f("DestinationPort"))
                if (
                    outbound == "true"
                    and port is not None
                    and port not in rule["excluded_ports"]
                    and rule["image_contains"] in (image or "").casefold()
                ):
                    alert = self.put(
                        "alr:" + rule["id"],
                        "alr",
                        dict(
                            rule=rule["id"],
                            name=rule["name"],
                            sev=rule["severity"],
                            source=rule["id"],
                            time=stamp,
                            host=host,
                            rec=ev,
                            src=ev,
                            why=[
                                ["Image", image, rule["image_contains"]],
                                ["Initiated", "true", "outbound"],
                                [
                                    "DestinationPort",
                                    str(port),
                                    "исключены " + str(rule["excluded_ports"]),
                                ],
                            ],
                        ),
                        raw,
                        ev,
                    )
                    edge(self.db, alert, net, "rel")
                    edge(self.db, net, alert, "alert")


def reconcile(db):
    # GUID joins avoid treating PID reuse or the same PID on another machine as identity.
    for key, kind, forward, reverse in [
        ("parent_guid", "proc", "par", "kids"),
        ("process_guid", "net", "proc", "net"),
    ]:
        rows = db.execute(
            """SELECT a.id,b.id FROM objects a JOIN objects b ON b.guid=json_extract(a.data,?) AND lower(b.host)=lower(a.host)
                        WHERE a.t=? AND b.t='proc'""",
            ("$." + key, kind),
        )
        for a, b in rows:
            edge(db, a, b, forward)
            edge(db, b, a, reverse)
    for a, p in db.execute(
        "SELECT a.a,p.b FROM edges a JOIN edges p ON a.b=p.a WHERE a.role='rel' AND p.role='proc'"
    ).fetchall():
        edge(db, a, p, "rel")
        edge(db, p, a, "alr")
    db.execute(
        "CREATE INDEX IF NOT EXISTS obj_path ON objects(lower(host),lower(json_extract(data,'$.path')),t)"
    )
    for (
        p,
        f,
    ) in db.execute("""SELECT p.id,f.id FROM objects p JOIN objects f ON lower(f.host)=lower(p.host) AND lower(json_extract(f.data,'$.path'))=lower(json_extract(p.data,'$.path'))
                      WHERE p.t='proc' AND f.t='file'"""):
        edge(db, p, f, "file")
        edge(db, f, p, "procs")

    # A matching SHA-256 links file content even when the drive letter is unknown.
    db.execute(
        "CREATE INDEX IF NOT EXISTS obj_sha ON objects(lower(json_extract(data,'$.sha')),t)"
    )
    for (
        p,
        f,
    ) in db.execute("""SELECT p.id,f.id FROM objects p JOIN objects f ON lower(json_extract(p.data,'$.sha'))=lower(json_extract(f.data,'$.sha'))
                      WHERE p.t='proc' AND f.t='file' AND length(json_extract(f.data,'$.sha'))=64"""):
        edge(db, p, f, "files_by_hash")
        edge(db, f, p, "procs")
    db.execute("CREATE INDEX IF NOT EXISTS obj_instance ON objects(pid,host,t,time)")
    for (
        a,
        b,
    ) in db.execute("""SELECT a.id,b.id FROM objects a JOIN objects b ON a.pid=b.pid AND a.host=b.host COLLATE NOCASE
        AND a.name=b.name COLLATE NOCASE AND a.source<>b.source AND a.t='proc' AND b.t='proc'
        AND strftime('%s',a.time)=strftime('%s',b.time)"""):
        edge(db, a, b, "instances")
    for (
        f,
        e,
    ) in db.execute("""SELECT f.id,e.id FROM objects f JOIN objects e ON e.id=json_extract(f.data,'$.src')
                             WHERE f.t='file' AND e.t='evt' """):
        edge(db, f, e, "evts")


def xmlrecord(node):
    def text(q):
        return node.findtext("./{*}System/{*}" + q)

    def attr(q, k):
        n = node.find("./{*}System/{*}" + q)
        return n.get(k) if n is not None else None

    return dict(
        record_id=integer(text("EventRecordID")),
        event_id=integer(text("EventID")),
        host=text("Computer"),
        channel=text("Channel"),
        provider=attr("Provider", "Name"),
        time=attr("TimeCreated", "SystemTime"),
        fields={
            d.get("Name", str(i)): d.text
            for i, d in enumerate(node.findall("./{*}EventData/{*}Data"))
        },
    )


def flat(row):
    if not isinstance(row, dict):
        raise ValueError("Expected a JSON object per record")
    aliases = {
        "EventRecordID": "record_id",
        "EventID": "event_id",
        "Computer": "host",
        "Channel": "channel",
        "Provider": "provider",
        "TimeCreated": "time",
        "Id": "event_id",
        "RecordId": "record_id",
        "ProviderName": "provider",
        "MachineName": "host",
        "LogName": "channel",
    }
    wrapped = row.get("Event", row)
    if isinstance(wrapped, dict) and isinstance(wrapped.get("System"), dict):
        row = dict(wrapped["System"], EventData=wrapped.get("EventData", {}))
    r = {aliases.get(k, k): v for k, v in row.items()}
    for k, field in [
        ("time", "SystemTime"),
        ("provider", "Name"),
        ("event_id", "#text"),
    ]:
        if isinstance(r.get(k), dict):
            r[k] = r[k].get(field) or r[k].get("@" + field)

    f = r.get("fields", r.get("EventData"))
    r["fields"] = (
        json.loads(f)
        if isinstance(f, str)
        else (
            f
            if isinstance(f, dict)
            else {k: v for k, v in r.items() if k not in aliases.values()}
        )
    )
    return r


def evtx_rows(path):
    from Evtx.Evtx import Evtx

    if path.stat().st_size < 4096:
        raise ValueError("Неполный заголовок EVTX")
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    with Evtx(str(path)) as log:
        header = log.get_file_header()
        if not header.verify():
            raise ValueError("Некорректный заголовок EVTX")
        if path.stat().st_size < 4096 + header.chunk_count() * 65536:
            raise ValueError("В EVTX отсутствует часть заявленных блоков")
        for index, chunk in enumerate(log.chunks(), 1):
            end = chunk.next_record_offset()
            if not 512 <= end <= 65536 or not chunk.verify():
                raise ValueError(f"Повреждён блок EVTX №{index}")
            position = 512
            for record in chunk.records():
                length = record.length()
                if (record.magic() != 0x2A2A or length < 28 or
                        position + length > end or not record.verify()):
                    raise ValueError(f"Повреждена запись в блоке EVTX №{index}")
                raw = record.xml()
                yield xmlrecord(etree.fromstring(raw.encode("utf-8"), parser)), raw
                position += length
            if position != end:
                raise ValueError(f"Неполная запись в блоке EVTX №{index}")


def logrows(path):
    ext = path.suffix.lower()
    if ext == ".evtx":
        yield from evtx_rows(path)
    elif ext == ".xml":
        for _, el in etree.iterparse(
            str(path),
            events=("end",),
            tag="{*}Event",
            resolve_entities=False,
            no_network=True,
        ):
            yield xmlrecord(el), etree.tostring(el, encoding="unicode")
            el.clear()
            while el.getprevious() is not None:
                del el.getparent()[0]
    elif ext in (".csv", ".jsonl", ".ndjson"):
        with path.open(encoding="utf-8-sig", newline="") as f:
            rows = (
                csv.DictReader(f)
                if ext == ".csv"
                else (json.loads(line) for line in f if line.strip())
            )
            for row in rows:
                yield flat(row), encode(row)
    else:
        raise ValueError("Unsupported log extension: " + ext)
