"""Run the detection engine over chunks from any connector.

This module has no Rich/Typer code, so the CLI, reports and tests can all
reuse it. Findings keep the raw value in memory (the fix
command will need it later); only the output layer masks it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from spillcheck.connectors.base import Chunk, VectorStoreConnector
from spillcheck.detectors.engine import CustomRule, Finding, detect


@dataclass(frozen=True)
class ChunkFinding:
    """A finding plus where it was found."""

    collection: str
    chunk_id: str
    field: str  # "text" or "metadata.<key>"
    finding: Finding


@dataclass
class CollectionSummary:
    chunks_scanned: int = 0
    chunks_with_pii: int = 0
    by_type: Counter = field(default_factory=Counter)


@dataclass
class ScanResult:
    summaries: dict[str, CollectionSummary] = field(default_factory=dict)
    findings: list[ChunkFinding] = field(default_factory=list)


def scan_chunk(chunk: Chunk, use_ner: bool = True, rules: list[CustomRule] | None = None) -> list[ChunkFinding]:
    """Scan the chunk text and every string metadata value. ``use_ner=False`` skips the slow NER step."""
    fields = [("text", chunk.text)]
    fields += [(f"metadata.{key}", value) for key, value in chunk.metadata.items() if isinstance(value, str)]

    results = []
    for field_name, value in fields:
        for finding in detect(value, rules=rules, use_ner=use_ner):
            results.append(ChunkFinding(chunk.collection, chunk.id, field_name, finding))
    return results


def scan_connector(
    connector: VectorStoreConnector,
    batch_size: int = 500,
    on_chunk: Callable[[], None] | None = None,
    use_ner: bool = True,
    rules: list[CustomRule] | None = None,
) -> ScanResult:
    """Scan every chunk the connector yields. ``on_chunk`` is called after each one (progress bar)."""
    result = ScanResult()
    for chunk in connector.iter_chunks(batch_size):
        summary = result.summaries.setdefault(chunk.collection, CollectionSummary())
        found = scan_chunk(chunk, use_ner=use_ner, rules=rules)

        summary.chunks_scanned += 1
        if found:
            summary.chunks_with_pii += 1
        summary.by_type.update(cf.finding.type for cf in found)
        result.findings.extend(found)

        if on_chunk:
            on_chunk()
    return result
