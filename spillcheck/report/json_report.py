"""JSON report: the report dict, as-is (values already masked).

Stable key order and 2-space indentation, so reports diff cleanly in Git
and are easy to post-process with ``jq`` in CI.
"""

from __future__ import annotations

import json


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
