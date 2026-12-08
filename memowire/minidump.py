"""Read module metadata from the little-endian MINIDUMP_MODULE_LIST stream."""
import os
import struct
from pathlib import PureWindowsPath


def index_modules(writer, path, commit_batch):
    with path.open("rb") as stream:
        file_size = os.fstat(stream.fileno()).st_size

        def read_at(offset, size):
            if offset + size > file_size:
                raise ValueError("Данные MiniDump выходят за границы файла")
            stream.seek(offset)
            data = stream.read(size)
            if len(data) != size:
                raise ValueError("Файл MiniDump неполон")
            return data

        magic, version, streams, directory = struct.unpack_from("<4sIII", read_at(0, 32))
        if magic != b"MDMP" or version & 0xffff != 0xa793:
            raise ValueError("Ожидался дамп процесса в формате MiniDump")
        if directory + streams * 12 > file_size:
            raise ValueError("Неполный каталог потоков MiniDump")

        modules = None
        for i in range(streams):
            kind, length, rva = struct.unpack("<III", read_at(directory + i * 12, 12))
            if kind == 4:  # ModuleListStream
                if modules is not None:
                    raise ValueError("Повторный список модулей MiniDump")
                modules = rva, length
        if modules is None:
            raise ValueError("В MiniDump нет потока со списком модулей")

        start, length = modules
        if length < 4 or start + length > file_size:
            raise ValueError("Некорректный размер списка модулей")
        count, = struct.unpack("<I", read_at(start, 4))
        record_size = 108  # MINIDUMP_MODULE, including both reserved 64-bit fields
        if count * record_size + 4 > length:
            raise ValueError("Неполный список модулей MiniDump")
        for index in range(count):
            offset = start + 4 + index * record_size
            base, size, _, _, name_rva = struct.unpack("<QIIII", read_at(offset, 24))
            name_size, = struct.unpack("<I", read_at(name_rva, 4))
            if name_size % 2 or name_size > 131072:
                raise ValueError("Некорректная длина имени модуля MiniDump")
            name = read_at(name_rva + 4, name_size).decode("utf-16-le")
            data = dict(name=PureWindowsPath(name).name, path=name,
                        base=f"0x{base:016x}", size=size)
            writer.put(f"module:{writer.source}:{index}", "module", data, dict(rva=offset))
            if (index + 1) % 100 == 0:
                commit_batch()
        return count
