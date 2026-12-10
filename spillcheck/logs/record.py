"""Shared types for prompt-log readers.

Every reader (JSONL, OpenAI, LangSmith) turns its file format into a stream
of ``LogRecord`` objects. The scanner only ever sees ``LogRecord``s, so
supporting a new log format means writing one reader function; nothing else
changes. Same idea as ``Chunk`` for vector-store connectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Message:
    """One chat message.

    ``role`` is "system", "developer", "user", "assistant", "tool", or
    "prompt" (a bare prompt string with no roles, e.g. {"prompt": "..."}).
    """

    role: str
    content: str


@dataclass(frozen=True)
class LogRecord:
    """One request sent to an LLM (plus its response messages, if logged)."""

    id: str
    timestamp: str | None
    model: str | None
    messages: list[Message] = field(default_factory=list)


class LogFormatError(Exception):
    """A problem the user can fix (bad JSON, unknown format).

    The CLI prints the message as-is, without a traceback.
    """


def content_to_text(content: Any) -> str:
    """Turn a message ``content`` into plain text.

    OpenAI allows either a string or a list of parts such as
    ``[{"type": "text", "text": "hi"}, {"type": "image_url", ...}]``.
    We keep the text parts (joined by newlines) and ignore images.
    """
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = []
        for part in content:
            if isinstance(part, str):
                texts.append(part)
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                texts.append(part["text"])
        return "\n".join(texts)
    return str(content)


def message_from_dict(raw: dict) -> Message:
    """Build a ``Message`` from an OpenAI-style ``{"role": ..., "content": ...}`` dict."""
    return Message(role=str(raw.get("role", "unknown")), content=content_to_text(raw.get("content")))
