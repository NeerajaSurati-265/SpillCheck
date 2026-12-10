"""Load documents.jsonl into a persistent Chroma collection for scanner tests.

Creates (or recreates) the collection ``support_docs`` at
``tests/fixtures/chroma_db/``, embedding each document locally with the
sentence-transformers model ``all-MiniLM-L6-v2`` and storing ``source`` in
the metadata. Re-running is idempotent: the collection is dropped first.

Needs the ``embed`` extra: ``pip install -e ".[embed]"`` (or ``.[dev]``).

Usage::

    python tests/fixtures/build_chroma.py
    python tests/fixtures/build_chroma.py --path /some/other/chroma_db
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import chromadb
from chromadb.config import Settings
from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction

from spillcheck.embeddings import EmbeddingsUnavailable, require_sentence_transformers

FIXTURES_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = FIXTURES_DIR / "chroma_db"
DOCUMENTS_PATH = FIXTURES_DIR / "documents.jsonl"
COLLECTION_NAME = "support_docs"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
BATCH_SIZE = 64


def load_documents(path: Path = DOCUMENTS_PATH) -> list[dict]:
    """Read documents.jsonl into a list of dicts."""
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def build(db_path: Path = DEFAULT_DB_PATH) -> int:
    """Build the ``support_docs`` collection at ``db_path`` and return its size.

    Raises ``EmbeddingsUnavailable`` if the ``embed`` extra isn't installed.
    """
    require_sentence_transformers()
    documents = load_documents()
    # Telemetry off: chromadb phones home by default, and SpillCheck promises nothing leaves the machine.
    client = chromadb.PersistentClient(path=str(db_path), settings=Settings(anonymized_telemetry=False))

    existing = {c if isinstance(c, str) else c.name for c in client.list_collections()}
    if COLLECTION_NAME in existing:
        client.delete_collection(COLLECTION_NAME)

    collection = client.create_collection(
        name=COLLECTION_NAME,
        embedding_function=SentenceTransformerEmbeddingFunction(model_name=EMBEDDING_MODEL),
        metadata={"embedding_model": EMBEDDING_MODEL},
    )

    for i in range(0, len(documents), BATCH_SIZE):
        batch = documents[i : i + BATCH_SIZE]
        collection.add(
            ids=[d["id"] for d in batch],
            documents=[d["text"] for d in batch],
            metadatas=[{"source": d["source"]} for d in batch],
        )

    return collection.count()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the support_docs Chroma fixture.")
    parser.add_argument("--path", type=Path, default=DEFAULT_DB_PATH, help="Chroma persist directory")
    args = parser.parse_args()
    try:
        count = build(args.path)
    except EmbeddingsUnavailable as exc:
        raise SystemExit(f"Error: {exc}") from None
    print(f"Collection '{COLLECTION_NAME}' at {args.path} now has {count} documents.")
