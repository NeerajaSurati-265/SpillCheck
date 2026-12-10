"""Read a JSON file holding a list of OpenAI chat request/response objects.

Each list item may be:

* a request:   {"model": ..., "messages": [...]}
* a response:  {"id": "chatcmpl-...", "created": 1717300000, "model": ..., "choices": [{"message": {...}}]}
* a pair:      {"request": {...}, "response": {...}}

Response messages (role "assistant") are kept: PII the model echoes back
in its answer is a leak path too.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from spillcheck.logs.record import LogFormatError, LogRecord, Message, message_from_dict


def read_openai(path: str | Path) -> Iterator[LogRecord]:
    """Yield one ``LogRecord`` per item in the JSON list."""
    items = load_json_list(path, wrapper_keys=("data", "items"))
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise LogFormatError(f"{path}: item {index} is not a JSON object")
        yield _record_from_item(item, index)


def load_json_list(path: str | Path, wrapper_keys: tuple[str, ...]) -> list:
    """Load a JSON file that is a list, or an object wrapping a list under one of ``wrapper_keys``."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LogFormatError(f"{path}: not valid JSON ({exc.msg}, line {exc.lineno})") from exc
    if isinstance(data, dict):
        for key in wrapper_keys:
            if isinstance(data.get(key), list):
                return data[key]
    if not isinstance(data, list):
        raise LogFormatError(f"{path}: expected a JSON list of records")
    return data


def _record_from_item(item: dict, index: int) -> LogRecord:
    request = item.get("request", item)
    response = item.get("response", item)

    messages = [message_from_dict(m) for m in request.get("messages", []) if isinstance(m, dict)]
    for choice in response.get("choices", []) or []:
        if isinstance(choice, dict) and isinstance(choice.get("message"), dict):
            messages.append(message_from_dict(choice["message"]))
    if "prompt" in request and not messages:  # legacy completions API
        messages.append(Message("prompt", str(request["prompt"])))

    return LogRecord(
        id=str(item.get("id") or response.get("id") or request.get("id") or f"item-{index}"),
        timestamp=_timestamp(item, request, response),
        model=request.get("model") or response.get("model"),
        messages=messages,
    )


def _timestamp(*objs: dict) -> str | None:
    """Prefer an explicit ``timestamp``; else convert OpenAI's Unix ``created`` to ISO 8601."""
    for obj in objs:
        if obj.get("timestamp"):
            return str(obj["timestamp"])
    for obj in objs:
        if isinstance(obj.get("created"), (int, float)):
            return datetime.fromtimestamp(obj["created"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return None
