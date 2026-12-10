"""Sanity checks for the Milestone 1 fixtures in tests/fixtures/."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tests.fixtures import generate

FIXTURES = Path(__file__).resolve().parent / "fixtures"
FILES = ["documents.jsonl", "prompts.jsonl", "ground_truth.jsonl"]


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


@pytest.fixture(scope="module")
def documents() -> list[dict]:
    return load_jsonl(FIXTURES / "documents.jsonl")


@pytest.fixture(scope="module")
def prompts() -> list[dict]:
    return load_jsonl(FIXTURES / "prompts.jsonl")


@pytest.fixture(scope="module")
def truth() -> list[dict]:
    return load_jsonl(FIXTURES / "ground_truth.jsonl")


def resolve_text(row: dict, documents: list[dict], prompts: list[dict]) -> str:
    """Return the text a ground-truth row points to (file + record_id + field)."""
    if row["file"] == "documents.jsonl":
        doc = next(d for d in documents if d["id"] == row["record_id"])
        assert row["field"] == "text"
        return doc["text"]
    rec = next(p for p in prompts if p["id"] == row["record_id"])
    match = re.fullmatch(r"messages\[(\d+)\]\.content", row["field"])
    assert match, row["field"]
    return rec["messages"][int(match.group(1))]["content"]


# --- independent Verhoeff checker (deliberately not imported from generate.py) ---
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]]
for _ in range(7):
    _P.append([[1, 5, 7, 6, 2, 8, 3, 0, 9, 4][x] for x in _P[-1]])


def _verhoeff_ok(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


# Standalone 12-digit runs: "XXXXXXXXXXXX" or "XXXX XXXX XXXX", not part of a
# longer digit sequence (plain or space-grouped, e.g. a 16-digit card).
STANDALONE_12 = re.compile(r"(?<!\d)(?<!\d )(\d{4} \d{4} \d{4}|\d{12})(?!\d)(?! \d)")


# ------------------------------------------------------------------- tests


def test_files_exist():
    for name in FILES:
        assert (FIXTURES / name).is_file(), f"missing {name}; run tests/fixtures/generate.py"


def test_counts_and_shape(documents, prompts):
    assert len(documents) == 200
    assert len({d["id"] for d in documents}) == 200
    assert all(set(d) == {"id", "source", "text"} for d in documents)

    assert len(prompts) == 100
    assert len({p["id"] for p in prompts}) == 100
    for p in prompts:
        assert set(p) == {"id", "timestamp", "model", "messages"}
        assert [m["role"] for m in p["messages"]] == ["system", "user"]


def test_ground_truth_spans_match_text(truth, documents, prompts):
    assert truth, "ground truth is empty"
    for row in truth:
        text = resolve_text(row, documents, prompts)
        assert text[row["start"] : row["end"]] == row["value"], row


def test_about_30_percent_of_documents_have_pii(truth, documents):
    with_pii = {r["record_id"] for r in truth if r["file"] == "documents.jsonl"}
    share = len(with_pii) / len(documents)
    assert 0.25 <= share <= 0.35, share


def test_origins(truth):
    prompt_origins = {r["origin"] for r in truth if r["file"] == "prompts.jsonl"}
    assert {"user", "template"} <= prompt_origins
    assert {r["origin"] for r in truth if r["file"] == "documents.jsonl"} == {"document"}


def test_near_miss_12_digit_numbers_fail_verhoeff(truth, documents, prompts):
    """Every standalone 12-digit number outside a GT span must be an invalid Aadhaar."""
    gt_by_text: dict[tuple, list[tuple[int, int]]] = {}
    for r in truth:
        gt_by_text.setdefault((r["file"], r["record_id"], r["field"]), []).append((r["start"], r["end"]))

    texts = [(("documents.jsonl", d["id"], "text"), d["text"]) for d in documents]
    for p in prompts:
        for i, m in enumerate(p["messages"]):
            texts.append((("prompts.jsonl", p["id"], f"messages[{i}].content"), m["content"]))

    checked = 0
    for key, text in texts:
        spans = gt_by_text.get(key, [])
        for m in STANDALONE_12.finditer(text):
            if any(s < m.end() and m.start() < e for s, e in spans):
                continue
            checked += 1
            assert not _verhoeff_ok(m.group().replace(" ", "")), (key, m.group())
    assert checked > 0, "expected some 12-digit near-misses"


def test_generation_is_deterministic(tmp_path):
    generate.main(tmp_path)
    for name in FILES:
        assert (tmp_path / name).read_bytes() == (FIXTURES / name).read_bytes(), name


def test_chroma_collection():
    db = FIXTURES / "chroma_db"
    if not db.exists():
        pytest.skip("chroma_db not built; run tests/fixtures/build_chroma.py")
    chromadb = pytest.importorskip("chromadb")
    # Telemetry off: chromadb phones home by default, and SpillCheck promises nothing leaves the machine.
    settings = chromadb.config.Settings(anonymized_telemetry=False)
    collection = chromadb.PersistentClient(path=str(db), settings=settings).get_collection("support_docs")
    assert collection.count() == 200
    got = collection.get(ids=["doc-0001"], include=["metadatas"])
    assert "source" in got["metadatas"][0]
