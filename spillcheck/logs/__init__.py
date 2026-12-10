"""Prompt-log readers. Use ``read_logs(path, fmt)`` to pick the right one.

Formats:
    jsonl      one OpenAI-style request (or {"prompt": ...}) per line
    openai     a JSON list of OpenAI chat request/response objects
    langsmith  a LangSmith run export (JSON list of runs)
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from spillcheck.logs.jsonl import read_jsonl
from spillcheck.logs.langsmith import read_langsmith
from spillcheck.logs.openai import read_openai
from spillcheck.logs.record import LogFormatError, LogRecord, Message

READERS = {"jsonl": read_jsonl, "openai": read_openai, "langsmith": read_langsmith}

__all__ = ["READERS", "LogFormatError", "LogRecord", "Message", "infer_format", "read_logs"]


def read_logs(path: str | Path, fmt: str | None = None) -> Iterator[LogRecord]:
    """Yield ``LogRecord``s from ``path``. ``fmt=None`` infers the format."""
    path = Path(path)
    if not path.is_file():
        raise LogFormatError(f"Log file does not exist: {path}")
    fmt = fmt or infer_format(path)
    if fmt not in READERS:
        raise LogFormatError(f"Unknown format '{fmt}'. Choose one of: {', '.join(READERS)}")
    return READERS[fmt](path)


def infer_format(path: Path) -> str:
    """Guess the format from the extension; for ``.json``, peek at the first item.

    ``.json`` is ambiguous (OpenAI list vs LangSmith export), so we look for
    LangSmith's run fields (``inputs`` / ``run_type``) in the first item.
    """
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        return "jsonl"
    if suffix == ".json":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise LogFormatError(f"{path}: not valid JSON ({exc.msg}, line {exc.lineno})") from exc
        if isinstance(data, dict) and isinstance(data.get("runs"), list):
            return "langsmith"
        first = data[0] if isinstance(data, list) and data else {}
        if isinstance(first, dict) and ("inputs" in first or "run_type" in first):
            return "langsmith"
        return "openai"
    raise LogFormatError(f"Cannot infer the log format of '{path.name}'; pass --format jsonl|openai|langsmith")
