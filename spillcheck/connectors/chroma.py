"""Read stored text and metadata from a persistent Chroma database.

Why text and metadata, not vectors: an embedding is a list of floats. You
cannot run a regex or a checksum on it, and you cannot turn it back into
the exact original text. But Chroma (like most vector DBs) stores the
original chunk text next to the vector, and that text is exactly what the
chatbot returns to a user at query time. So that text, plus the metadata,
is where personal data leaks from, and it's what we scan. We never ask
Chroma for embeddings, which also keeps reads fast.

Read-only by design: the connector only calls read methods
(``list_collections``, ``get_collection``, ``count``, ``get``). It never
adds, updates or deletes anything in the user's DB. Changes happen only in
the ``fix`` command (Milestone 7), and only after a backup.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import chromadb
from chromadb.config import Settings

from spillcheck.connectors.base import Chunk, ConnectorError

CHROMA_DB_FILE = "chroma.sqlite3"


class ChromaConnector:
    """Iterate over the chunks of one or all collections in a Chroma persist directory."""

    def __init__(self, path: str | Path, collection: str | None = None) -> None:
        path = Path(path)
        # Check BEFORE opening: PersistentClient would silently create a new,
        # empty DB at a path that doesn't exist, and we'd "scan" nothing.
        if not path.exists():
            raise ConnectorError(f"Path does not exist: {path}")
        if not path.is_dir() or not (path / CHROMA_DB_FILE).exists():
            raise ConnectorError(f"Not a Chroma database (no {CHROMA_DB_FILE} found): {path}")

        self.path = path
        # Telemetry off: chromadb phones home by default, and SpillCheck promises nothing leaves the machine.
        self._client = chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))

        available = self.collection_names()
        if collection is not None and collection not in available:
            names = ", ".join(available) or "(none)"
            raise ConnectorError(f"Collection '{collection}' not found. Available: {names}")
        self.collections = [collection] if collection else available

    def collection_names(self) -> list[str]:
        """Names of all collections in the DB (sorted, so scans are repeatable)."""
        # Older chromadb returns Collection objects, newer returns plain names.
        return sorted(c if isinstance(c, str) else c.name for c in self._client.list_collections())

    def count(self) -> int:
        return sum(self._client.get_collection(name).count() for name in self.collections)

    def iter_chunks(self, batch_size: int = 500) -> Iterator[Chunk]:
        for name in self.collections:
            collection = self._client.get_collection(name)
            offset = 0
            while True:
                batch = collection.get(
                    limit=batch_size,
                    offset=offset,
                    include=["documents", "metadatas"],  # never "embeddings"
                )
                ids = batch["ids"]
                if not ids:
                    break
                documents = batch["documents"] or [None] * len(ids)
                metadatas = batch["metadatas"] or [None] * len(ids)
                for chunk_id, text, metadata in zip(ids, documents, metadatas):
                    yield Chunk(
                        collection=name,
                        id=chunk_id,
                        text=text or "",
                        metadata=dict(metadata or {}),
                    )
                offset += len(ids)
