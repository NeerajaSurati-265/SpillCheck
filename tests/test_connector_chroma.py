"""ChromaConnector: batching, metadata, and friendly errors."""

import json

import pytest

from spillcheck.connectors.base import ConnectorError
from spillcheck.connectors.chroma import ChromaConnector
from tests.conftest import FIXTURES


def _documents():
    lines = (FIXTURES / "documents.jsonl").read_text().splitlines()
    return {d["id"]: d for d in map(json.loads, lines)}


def test_count(chroma_fixture_path):
    assert ChromaConnector(chroma_fixture_path).count() == 200


def test_batches_yield_every_chunk_once(chroma_fixture_path):
    # 7 doesn't divide 200, so the last batch is partial.
    chunks = list(ChromaConnector(chroma_fixture_path).iter_chunks(batch_size=7))
    ids = [c.id for c in chunks]
    assert len(ids) == 200
    assert len(set(ids)) == 200

    docs = _documents()
    for chunk in chunks:
        assert chunk.collection == "support_docs"
        assert chunk.text == docs[chunk.id]["text"]
        assert chunk.metadata["source"] == docs[chunk.id]["source"]


def test_collection_filter(chroma_fixture_path):
    connector = ChromaConnector(chroma_fixture_path, collection="support_docs")
    assert connector.collections == ["support_docs"]


def test_unknown_collection(chroma_fixture_path):
    with pytest.raises(ConnectorError, match="not found.*support_docs"):
        ChromaConnector(chroma_fixture_path, collection="nope")


def test_missing_path_is_not_created(tmp_path):
    missing = tmp_path / "does_not_exist"
    with pytest.raises(ConnectorError, match="does not exist"):
        ChromaConnector(missing)
    assert not missing.exists()


def test_plain_directory_is_not_chroma(tmp_path):
    with pytest.raises(ConnectorError, match="Not a Chroma database"):
        ChromaConnector(tmp_path)


def test_telemetry_is_disabled(chroma_fixture_path):
    connector = ChromaConnector(chroma_fixture_path)
    assert connector._client.get_settings().anonymized_telemetry is False
