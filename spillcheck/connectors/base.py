"""Shared types for vector-store connectors.

Every connector (Chroma now; FAISS and pgvector in Milestone 8) turns its
store into a stream of ``Chunk`` objects. The scanner only ever sees
``Chunk``s, so adding a new vector DB means writing one class with
``count()`` and ``iter_chunks()``; nothing else changes.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class Chunk:
    """One stored record: its text plus metadata. Never the embedding vector."""

    collection: str
    id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


class VectorStoreConnector(Protocol):
    """What the scanner needs from any vector store."""

    def count(self) -> int:
        """Total number of chunks that ``iter_chunks`` will yield (for the progress bar)."""
        ...

    def iter_chunks(self, batch_size: int = 500) -> Iterator[Chunk]:
        """Yield every chunk, reading from the store ``batch_size`` records at a time."""
        ...


class ConnectorError(Exception):
    """A problem the user can fix (bad path, unknown collection).

    The CLI prints the message as-is, without a traceback.
    """
