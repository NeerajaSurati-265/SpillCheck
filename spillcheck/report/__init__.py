"""Reports: build one masked report dict, render it to terminal / Markdown / JSON.

``write_reports`` saves the file formats picked with ``--report md,json``.
"""

from __future__ import annotations

import re
from pathlib import Path

from spillcheck.report.json_report import to_json
from spillcheck.report.markdown import to_markdown

# format name -> (file extension, renderer)
FORMATS = {"md": ("md", to_markdown), "json": ("json", to_json)}
DEFAULT_OUT_DIR = Path("spillcheck-reports")


def parse_formats(value: str | None) -> list[str]:
    """Parse "md,json" into ["md", "json"]. Raises ValueError on an unknown format."""
    if not value:
        return []
    formats = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        raise ValueError(f"Unknown report format(s): {', '.join(unknown)}. Choose from: {', '.join(FORMATS)}")
    return list(dict.fromkeys(formats))  # de-duplicate, keep order


def report_basename(report: dict) -> str:
    """e.g. "spillcheck-scan-db-chroma-20261210-143005" (time of the scan, UTC)."""
    command = re.sub(r"[^a-z0-9]+", "-", report["metadata"]["command"].lower()).strip("-")
    stamp = re.sub(r"[^0-9T]", "", report["metadata"]["started_at"][:19]).replace("T", "-")
    return f"spillcheck-{command}-{stamp}"


def write_reports(report: dict, formats: list[str], out_dir: Path = DEFAULT_OUT_DIR) -> list[Path]:
    """Write one file per format into ``out_dir`` (created if needed) and return their paths."""
    if not formats:
        return []
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for fmt in formats:
        extension, render = FORMATS[fmt]
        path = out_dir / f"{report_basename(report)}.{extension}"
        path.write_text(render(report), encoding="utf-8")
        paths.append(path)
    return paths
