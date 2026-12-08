"""OpenAPI models for endpoints shared with the original MemoWire interface."""

from typing import Literal
from pydantic import BaseModel, ConfigDict


class SourceSummary(BaseModel):
    id: str
    type: Literal["log", "disk", "mem"]
    name: str
    sha256: str | None = None
    status: Literal["queued", "parsing", "done", "error"]
    records: int = 0
    progress: int
    error: str | None = None


class ProjectView(BaseModel):
    id: str
    name: str
    favorite: bool
    last_opened_at: str
    version: str
    sources: list[SourceSummary]


class Artifact(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    t: Literal["proc", "file", "net", "alr", "evt", "module"]
    source_id: str | None = None


class Page(BaseModel):
    items: list[Artifact]
    next_offset: int | None


class Reply(BaseModel):
    text_with_refs: str
    found: bool
    refs: list[str]
    mood: Literal["found", "not_found", "smalltalk"]
    advice: list[str] | None = None


class DeleteResult(BaseModel):
    id: str
    status: int
    error: str | None = None


class Deleted(BaseModel):
    deleted: list[str]
    evidence_untouched: bool
    removed_bytes: int
    results: list[DeleteResult]
    return_to_start: bool
