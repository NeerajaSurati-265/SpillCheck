# SpillCheck

Audit what is stored in **vector databases** and sent in **LLM prompts** for personal data
(Aadhaar, PAN, Indian phone, IFSC, email, cards, names, addresses). Runs fully locally.

> Status: Milestone 1 (fixtures). Scanning commands arrive in later milestones.

## Setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
# CPU-only torch first (avoids ~GBs of CUDA wheels pulled in by sentence-transformers)
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -e ".[dev]"
python -m spacy download en_core_web_sm
spillcheck --version
```

## Test fixtures

Fake data lives in `tests/fixtures/`. It is generated with Faker (`en_IN`) and a fixed seed (42), so
regenerating gives byte-identical files.

```bash
python tests/fixtures/generate.py       # documents.jsonl, prompts.jsonl, ground_truth.jsonl
python tests/fixtures/build_chroma.py   # Chroma collection `support_docs` in tests/fixtures/chroma_db/
pytest -v
```

If ROS (or anything else) is on your `PYTHONPATH`, pytest may auto-load foreign plugins and fail;
run `PYTHONPATH= pytest -v` instead.

`build_chroma.py` downloads the `all-MiniLM-L6-v2` embedding model (~90 MB) on first run.
`chroma_db/` is not committed; rebuild it with the command above.
