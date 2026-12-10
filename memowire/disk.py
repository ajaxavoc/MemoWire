"""Index allocated entries in a read-only disk image."""
import hashlib
import struct
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import PureWindowsPath
from .ingest import slug


def ntfs_times(entry, tsk):
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    times = []
    for attr in entry:
        kind = attr.info.type
        if kind == tsk.TSK_FS_ATTR_TYPE_NTFS_SI:
            source, start = "$STANDARD_INFORMATION", 0
        elif kind == tsk.TSK_FS_ATTR_TYPE_NTFS_FNAME:
            source, start = "$FILE_NAME", 8
        else:
            continue
        raw = entry.read_random(0, start + 32, kind, attr.info.id)
        ticks = struct.unpack_from("<4Q", raw, start)
        values = {}
        for key, tick in zip(("created", "modified", "metadata_changed", "accessed"), ticks):
            if not tick:
                continue
            seconds, fraction = divmod(tick, 10_000_000)
            try:
                dt = epoch + timedelta(seconds=seconds)
            except OverflowError:
                continue
            values[key] = f"{dt:%Y-%m-%dT%H:%M:%S}.{fraction:07d}Z"
        if values:
            times.append(dict(attribute=source, attribute_id=attr.info.id, **values))
    return times


def read_file(entry, size):
    digest = hashlib.sha256()
    position = 0
    while position < size:
        data = entry.read_random(position, min(1024 * 1024, size - position))
        if not data:
            raise IOError("Не удалось прочитать файл образа полностью")
        digest.update(data)
        position += len(data)
    return digest.hexdigest()


def open_ewf(path):
    import pyewf

    # A classic EWF segment ends in a 76-byte section descriptor.
    with path.open("rb") as segment:
        if segment.read(8) != b"EVF\x09\x0d\x0a\xff\x00" or segment.seek(0, 2) < 89:
            raise ValueError("Некорректный заголовок E01")
        segment.seek(-76, 2)
        terminator = segment.read(16).rstrip(b"\0")
        if terminator == b"next":
            raise ValueError("Требуются дополнительные сегменты: поддерживается только односегментный E01")
        if terminator != b"done":
            raise ValueError("Отсутствует завершающая секция образа E01")

    handle = pyewf.handle()
    handle.open([str(path)])
    return handle


def open_vhd(path):
    import pyvhdi

    with path.open("rb") as stream:
        length = stream.seek(0, 2)
        if length < 512:
            raise ValueError("Образ VHD слишком короткий")
        stream.seek(-512, 2)
        footer = stream.read(512)
    checksum = int.from_bytes(footer[64:68], "big")
    if footer[:8] != b"conectix" or checksum != (~(sum(footer[:64]) + sum(footer[68:])) & 0xffffffff):
        raise ValueError("Повреждена завершающая запись VHD")
    handle = pyvhdi.open(str(path))
    try:
        if handle.disk_type == pyvhdi.disk_types.DIFFERENTIAL:
            raise ValueError("Для разностного VHD нужна объединённая копия диска")
        if handle.disk_type == pyvhdi.disk_types.FIXED and length != handle.media_size + 512:
            raise ValueError("Размер фиксированного VHD не соответствует заголовку")
    except Exception:
        handle.close()
        raise
    return handle


@contextmanager
def open_image(path, tsk):
    suffix = path.suffix.lower()
    if suffix not in {".e01", ".vhd"}:
        image = tsk.Img_Info(str(path), type=tsk.TSK_IMG_TYPE_RAW)
        try:
            yield image
        finally:
            image.close()
        return

    handle = open_vhd(path) if suffix == ".vhd" else open_ewf(path)
    try:
        class ContainerImage(tsk.Img_Info):
            def read(self, offset, size):
                return handle.read_buffer_at_offset(size, offset)

            def get_size(self):
                return handle.get_media_size()

        image = ContainerImage(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)
        try:
            yield image
        finally:
            image.close()
    finally:
        handle.close()


def index_disk(w, path, commit_batch):
    import pytsk3 as tsk

    with open_image(path, tsk) as image:
        return index_filesystems(w, image, tsk, commit_batch)


def index_filesystems(w, img, tsk, commit_batch):
    try:
        volume = tsk.Volume_Info(img)
        offsets = [part.start * volume.info.block_size for part in volume
                   if part.flags & tsk.TSK_VS_PART_FLAG_ALLOC]
    except OSError:
        offsets = []
    count = 0
    opened = 0
    for offset in offsets or [0]:
        try:
            fs = tsk.FS_Info(img, offset=offset)
        except OSError:
            continue
        opened += 1
        root = f"volume-{offset}"
        stack = [(fs.info.root_inum, root)]
        seen = set()
        # Hard links address the same file content within this filesystem.
        linked_content = {}
        while stack:
            inode, directory = stack.pop()
            if inode in seen:
                continue
            seen.add(inode)
            for entry in fs.open_dir(inode=inode):
                n = entry.info.name
                m = entry.info.meta
                if not n or not m or not m.flags & tsk.TSK_FS_META_FLAG_ALLOC:
                    continue
                name = n.name.decode("utf8", "replace")
                if name in (".", "..") or not n.flags & tsk.TSK_FS_NAME_FLAG_ALLOC:
                    continue
                full = directory + "\\" + name
                isdir = m.type == tsk.TSK_FS_META_TYPE_DIR
                if m.type != tsk.TSK_FS_META_TYPE_REG and not isdir:
                    continue
                sha = None
                if isdir:
                    stack.append((m.addr, full))
                elif m.nlink > 1:
                    key = (m.addr, m.seq, m.size)
                    if key not in linked_content:
                        linked_content[key] = read_file(entry, m.size)
                    sha = linked_content[key]
                else:
                    sha = read_file(entry, m.size)
                data = dict(
                    name=name, path=full, type="directory" if isdir else "file",
                    size=m.size, sha=sha,
                    times=ntfs_times(entry, tsk) if fs.info.ftype == tsk.TSK_FS_TYPE_NTFS else [],
                )
                w.put(
                    "file:" + slug(PureWindowsPath(name).stem),
                    "file",
                    data,
                    dict(offset=offset, inode=m.addr, **data),
                    full,
                )
                count += 1
                if count % 100 == 0:
                    commit_batch()
    if not opened:
        raise ValueError("Не обнаружено поддерживаемой файловой системы")
    return count
