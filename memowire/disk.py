"""Index allocated entries in a read-only raw disk image."""
import hashlib
from pathlib import PureWindowsPath
from .ingest import slug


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


def index_disk(w, path, commit_batch):
    import pytsk3 as tsk

    img = tsk.Img_Info(str(path), type=tsk.TSK_IMG_TYPE_RAW)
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
