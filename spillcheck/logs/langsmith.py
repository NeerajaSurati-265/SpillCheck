"""Read a LangSmith run export (a JSON list of runs).

We read what was *sent* to the model from each run's ``inputs``:

* ``inputs.messages``: chat messages. LangChain stores these in several
  shapes; all of these are accepted:
    {"role": "user", "content": "..."}                    (OpenAI style)
    {"type": "human", "data": {"content": "..."}}         (LangChain message dict)
    {"lc": 1, "kwargs": {"type": "human", "content": "..."}, ...}   (serialized object)
  and chat-model runs often nest them one level: ``[[msg, msg, ...]]``.
* ``inputs.prompt`` / ``inputs.prompts``: plain prompt strings (role "prompt").

Model name comes from ``extra.invocation_params.model`` (or
``extra.metadata.ls_model_name``) when present.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from spillcheck.logs.openai import load_json_list
from spillcheck.logs.record import LogFormatError, LogRecord, Message, content_to_text

# LangChain message types -> OpenAI-style roles.
ROLE_BY_TYPE = {"human": "user", "ai": "assistant", "system": "system", "tool": "tool", "function": "tool"}


def read_langsmith(path: str | Path) -> Iterator[LogRecord]:
    """Yield one ``LogRecord`` per run."""
    runs = load_json_list(path, wrapper_keys=("runs",))
    for index, run in enumerate(runs, start=1):
        if not isinstance(run, dict):
            raise LogFormatError(f"{path}: run {index} is not a JSON object")
        yield _record_from_run(run, index)


def _record_from_run(run: dict, index: int) -> LogRecord:
    inputs = run.get("inputs") or {}
    messages: list[Message] = []

    raw_messages = inputs.get("messages") or []
    if raw_messages and isinstance(raw_messages[0], list):  # [[...]]: one batch per call
        raw_messages = [m for batch in raw_messages for m in batch]
    messages.extend(_parse_message(m) for m in raw_messages if isinstance(m, dict))

    if not messages:
        prompts = inputs.get("prompts") or ([inputs["prompt"]] if "prompt" in inputs else [])
        messages.extend(Message("prompt", content_to_text(p)) for p in prompts)

    extra = run.get("extra") or {}
    model = (extra.get("invocation_params") or {}).get("model") or (extra.get("metadata") or {}).get("ls_model_name")
    return LogRecord(
        id=str(run.get("id", f"run-{index}")),
        timestamp=run.get("start_time"),
        model=model,
        messages=messages,
    )


def _parse_message(raw: dict) -> Message:
    """Normalise any of the LangChain message shapes to a ``Message``."""
    if "role" in raw:  # already OpenAI style
        return Message(str(raw["role"]), content_to_text(raw.get("content")))
    if "kwargs" in raw:  # serialized: {"lc": 1, "id": [..., "HumanMessage"], "kwargs": {...}}
        body = raw["kwargs"]
        msg_type = body.get("type") or _type_from_class_path(raw.get("id"))
    else:  # {"type": "human", "data": {"content": ...}}
        body = raw.get("data") or raw
        msg_type = raw.get("type")
    role = ROLE_BY_TYPE.get(str(msg_type).lower(), str(msg_type or "unknown"))
    return Message(role, content_to_text(body.get("content")))


def _type_from_class_path(class_path) -> str | None:
    """["langchain", "schema", "messages", "HumanMessage"] -> "human"."""
    if isinstance(class_path, list) and class_path:
        name = str(class_path[-1]).lower()
        for msg_type in ROLE_BY_TYPE:
            if name.startswith(msg_type):
                return msg_type
    return None
