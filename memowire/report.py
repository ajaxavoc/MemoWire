"""Create a Word report from saved event findings in one project."""
import re
from io import BytesIO

from docx import Document
from docx.shared import Pt

from .store import now


# Word uses XML 1.0. Keep unsupported code points visible in the report.
INVALID_XML = re.compile(r"[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def word_text(value):
    return INVALID_XML.sub(lambda match: f"\\u{ord(match[0]):04X}", str(value))


def build_findings_report(project, findings):
    doc = Document()
    doc.core_properties.title = "MemoWire · Отчёт по находкам"
    doc.core_properties.author = "MemoWire"
    doc.add_heading(doc.core_properties.title, 0)
    doc.add_heading(word_text(project["name"]), 1)
    doc.add_paragraph(f"ID проекта: {project['id']}")
    doc.add_paragraph(f"Дата экспорта (UTC): {now()}")
    doc.add_paragraph(f"Сохранено находок: {len(findings)}")

    for number, row in enumerate(findings, 1):
        pair = row.get("second")
        members = (row, pair) if pair else (row,)
        event_id = row["eid"] if row["eid"] is not None else "не указан"
        title = "Связь записей" if pair else f"{row['source_name']} · Event ID {event_id}"
        doc.add_heading(word_text(f"{number}. {title}"), 2)
        doc.add_paragraph(word_text(f"Находка сохранена (UTC): {row['created_at']}"))
        doc.add_heading("Заметка", 3)
        doc.add_paragraph(word_text(row["note"] or "Заметка не добавлена"))
        for member in members:
            if pair:
                doc.add_heading(word_text(f"{member['source_name']} · {member['name']}"), 3)
            for label, key in (
                ("Время события (UTC)", "time"), ("Хост", "host"),
                ("Источник", "source_id"), ("SHA-256 источника", "sha256"),
                ("ID записи", "object_id"),
            ):
                doc.add_paragraph(word_text(f"{label}: {member[key] or 'Нет данных'}"))
            doc.add_heading("Исходная запись", 3)
            run = doc.add_paragraph().add_run(word_text(member["raw"] or "Нет данных"))
            run.font.name = "Consolas"
            run.font.size = Pt(9)

    output = BytesIO()
    doc.save(output)
    return output.getvalue()
