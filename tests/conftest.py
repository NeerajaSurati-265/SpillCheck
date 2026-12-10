"""Shared pytest fixtures."""

from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CHROMA_DB = FIXTURES / "chroma_db"


@pytest.fixture(scope="session")
def chroma_fixture_path() -> Path:
    """Path to the sample Chroma DB, built from documents.jsonl if missing (it's gitignored)."""
    if not (CHROMA_DB / "chroma.sqlite3").exists():
        try:
            from tests.fixtures.build_chroma import build

            build(CHROMA_DB)
        except Exception as exc:  # e.g. embedding model not downloadable offline
            pytest.skip(f"Could not build Chroma fixture: {exc}")
    return CHROMA_DB
