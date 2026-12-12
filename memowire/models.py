from typing import Literal
from pydantic import BaseModel, Field, ConfigDict


class Model(BaseModel):
    model_config = ConfigDict(
        extra="forbid", str_strip_whitespace=True, allow_inf_nan=False
    )


class Project(Model):
    name: str = Field(min_length=1, max_length=160)


class Edit(Model):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    favorite: bool | None = None


class Delete(Model):
    ids: list[str] = Field(min_length=1, max_length=200)
    confirm: bool = Field(default=False, strict=True)


class Source(Model):
    path: str
    type: Literal["mem", "disk", "log"] | None = None
    host: str | None = None


class ComparisonPair(Model):
    left_id: str
    right_id: str


class FindingNote(Model):
    note: str = Field(max_length=16000)


class Finding(FindingNote):
    object_id: str
    note: str = Field(default="", max_length=16000)


class Chat(Model):
    title: str = Field(default="Новый чат", min_length=1, max_length=250)


class ChatEdit(Model):
    title: str | None = Field(None, min_length=1, max_length=250)
    draft: str | None = Field(None, max_length=32000)
    last_artifact: str | None = None


class Mark(Model):
    k: Literal["hl", "ar", "rc"]
    c: str = Field(pattern=r"^#[0-9A-Fa-f]{3}([0-9A-Fa-f]{3})?$")
    x1: float = Field(ge=0)
    y1: float = Field(ge=0)
    x2: float = Field(ge=0)
    y2: float = Field(ge=0)


class Attachment(Model):
    original_png: str = Field(max_length=16_000_000)
    marks: list[Mark] = Field(default_factory=list, max_length=1000)


class Message(Model):
    text: str = Field(default="", max_length=32000)
    context: str | None = None
    attachments: list[Attachment] = Field(default_factory=list, max_length=4)


class Settings(Model):
    timezone: str | None = None
    provider: Literal["extractive", "ollama", "llama.cpp"] | None = None
    model: str | None = Field(None, max_length=250)
    language: Literal["ru", "en"] | None = None
    paths: dict[str, str] | None = None
