"""Optional embedding support (the ``embed`` extra).

Scanning never needs embeddings: SpillCheck reads stored text, not vectors.
Only re-embedding needs a model (building the test Chroma fixture now, the
``fix`` command later). sentence-transformers pulls in torch (hundreds of MB
to several GB), so it lives in an optional extra and the core install stays
light. Import this module's helper before touching sentence-transformers.
"""

from __future__ import annotations

import importlib.util

INSTALL_HINT = "Install with: pip install 'spillcheck[embed]'"


class EmbeddingsUnavailable(RuntimeError):
    """sentence-transformers is not installed."""


def require_sentence_transformers() -> None:
    """Raise ``EmbeddingsUnavailable`` with an install hint if sentence-transformers is missing.

    ``find_spec`` checks that the package is installed WITHOUT importing it
    (importing would load torch, which is slow).
    """
    if importlib.util.find_spec("sentence_transformers") is None:
        raise EmbeddingsUnavailable(f"This needs sentence-transformers (embedding models). {INSTALL_HINT}")
