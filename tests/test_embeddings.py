"""The [embed] extra guard: a clear install hint instead of an ImportError."""

import importlib.util

import pytest

from spillcheck import embeddings


def test_missing_sentence_transformers_gives_install_hint(monkeypatch):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    with pytest.raises(embeddings.EmbeddingsUnavailable, match=r"pip install 'spillcheck\[embed\]'"):
        embeddings.require_sentence_transformers()


def test_core_modules_do_not_import_torch():
    """Scanning, reports and evaluate must work on the light install (no torch)."""
    import subprocess
    import sys

    code = (
        "import sys, spillcheck.cli, spillcheck.report.build, spillcheck.evaluate;"
        "print('torch' in sys.modules or 'sentence_transformers' in sys.modules)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "False"
