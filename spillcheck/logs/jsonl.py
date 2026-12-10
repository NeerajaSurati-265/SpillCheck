"""Read JSONL prompt logs: one request per line.

Two line shapes are accepted:

    {"id": "req-1", "timestamp": "...", "model": "gpt-4o", "messages": [{"role": ..., "content": ...}]}
    {"prompt": "Full prompt text as sent to the model"}

A bare ``prompt`` has no roles, so it becomes a single message with role
"prompt" (the scanner decides later whether its PII came from a template).
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from spillcheck.logs.record import LogFormatError, LogRecord, Message, content_to_text, message_from_dict


def read_jsonl(path: str | Path) -> Iterator[LogRecord]:
    """Yield one ``LogRecord`` per non-blank line of ``path``."""
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise LogFormatError(f"{path}: line {line_no} is not valid JSON ({exc.msg})") from exc
            if not isinstance(obj, dict):
                raise LogFormatError(f"{path}: line {line_no} is not a JSON object")
            yield _record_from_line(obj, line_no)


def _record_from_line(obj: dict, line_no: int) -> LogRecord:
    if isinstance(obj.get("messages"), list):
        messages = [message_from_dict(m) for m in obj["messages"] if isinstance(m, dict)]
    elif "prompt" in obj:
        messages = [Message("prompt", content_to_text(obj["prompt"]))]
    else:
        messages = []
    return LogRecord(
        id=str(obj.get("id", f"line-{line_no}")),
        timestamp=obj.get("timestamp"),
        model=obj.get("model"),
        messages=messages,
    )
