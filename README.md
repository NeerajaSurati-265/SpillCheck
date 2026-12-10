# SpillCheck

[![CI](https://github.com/NeerajaSurati-265/SpillCheck/actions/workflows/ci.yml/badge.svg)](https://github.com/NeerajaSurati-265/SpillCheck/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Audit the personal data inside your AI systems: what is stored in vector databases and what is sent
in LLM prompts.** SpillCheck finds PII (with strong support for Indian formats), scores its risk, and
writes masked reports. It runs fully locally: no data leaves your machine.

## The problem

RAG chatbots and AI features ingest thousands of documents and user messages. Nobody checks what
ends up in the vector database or in the prompts sent to model providers: Aadhaar numbers from
scanned PDFs, phone numbers from support tickets, salaries from HR files. Anyone who can query the
chatbot may be able to pull that data back out, and it can violate India's DPDP Act or the GDPR.

Code scanners tell you how personal data *could* flow through your code. SpillCheck audits the data
that actually *did* end up in your AI stack.

## What makes it different

- **Audits AI data at rest and in prompts**, not source code.
- **India-aware:** Aadhaar (Verhoeff checksum), PAN, Indian phone numbers, IFSC, plus email and
  cards (Luhn checksum). Names and addresses via Microsoft Presidio + spaCy, running locally.
- **Finds engineering bugs, not just user mistakes:** in prompt logs it separates PII typed by users
  from PII injected by the app's own prompt template, and names the template snippet responsible.
- **Local and deterministic:** no LLM, no cloud API. Same input, same findings, every time.
- **The audit tool never leaks:** every value in the terminal and in reports is masked
  (`XXXX XXXX 0124`, `r***@gmail.com`).

## Install

Requires Python 3.12+.

### Default (light): scanning only

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install git+https://github.com/NeerajaSurati-265/SpillCheck

# spaCy model for names/addresses (~13 MB). Without it, SpillCheck still runs regex + checksum
# detection and prints one warning.
python -m spacy download en_core_web_sm

spillcheck --version
```

This gives you `scan-db`, `scan-logs` and `evaluate`. It does **not** install torch: scanning reads
the stored text, never the vectors, so no embedding model is needed.

### With embeddings: `[embed]`

Building the fixture Chroma DB (and the upcoming `fix` command, which re-embeds redacted chunks with
the same model) needs sentence-transformers, which pulls in torch. On Linux, install CPU-only torch
first, or pip will fetch several GB of CUDA wheels you don't need:

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install "spillcheck[embed] @ git+https://github.com/NeerajaSurati-265/SpillCheck"
```

From a clone: `pip install ".[embed]"`. Without the extra, these commands stop with
`Install with: pip install 'spillcheck[embed]'`.

## Quickstart (bundled fake data)

The repo ships fake fixtures generated with Faker (`en_IN`): 200 documents (30% containing PII),
100 chat-prompt logs, and a ground-truth file listing every real PII value. All data is synthetic.

```bash
git clone https://github.com/NeerajaSurati-265/SpillCheck && cd SpillCheck
python3.12 -m venv .venv && source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu   # CPU-only torch for [embed]
pip install ".[embed]"
python -m spacy download en_core_web_sm

python tests/fixtures/build_chroma.py           # builds a Chroma DB `support_docs` (~90 MB model, first run only)
spillcheck scan-db chroma --path tests/fixtures/chroma_db
spillcheck scan-logs tests/fixtures/prompts.jsonl --report md,json
```

Only want to try prompt-log scanning? `pip install .` (no extra) is enough for the last command.

## Commands

### `scan-db`: scan a vector database

```bash
spillcheck scan-db chroma --path ./chroma_db                          # every collection
spillcheck scan-db chroma --path ./chroma_db --collection support_docs
spillcheck scan-db chroma --path ./chroma_db --no-ner                 # regex + checksums only (fast)
spillcheck scan-db chroma --path ./chroma_db --exposure internal --llm local --report md,json --out ./audit
```

Reads each chunk's text and string metadata in batches (read-only) and reports counts per
collection and PII type, risk per type, and the top findings.

### `scan-logs`: scan LLM prompt logs

```bash
spillcheck scan-logs ./logs/prompts.jsonl                             # format inferred from the file
spillcheck scan-logs ./langsmith_export.json --format langsmith       # jsonl | openai | langsmith
spillcheck scan-logs ./logs/prompts.jsonl --fail-on medium --report json
```

Splits PII by origin: **user** (typed by the end user), **template** (injected by the app's own
system prompt), and **model output** (echoed back by the model). The "Template leaks" table names
each snippet (e.g. `phone={PHONE_IN}`) and how many records it affected: one line of backend code
can leak data for every customer, so this is the highest-value fix.

### `evaluate`: measure accuracy (dev command)

```bash
spillcheck evaluate          # run from the repo root; writes docs/accuracy.md
```

Runs detection on the fixtures and prints precision / recall / F1 per PII type against
`tests/fixtures/ground_truth.jsonl`.

### Options shared by both scan commands

| Option | Values | Default | Meaning |
|---|---|---|---|
| `--exposure` | `public`, `internal` | `public` | Public chatbot or internal tool |
| `--llm` | `external`, `local` | `external` | Prompts (and retrieved chunks) go to a model provider, or to your own model |
| `--report` | `md`, `json`, `md,json` | none | Also write report files |
| `--out` | directory | `./spillcheck-reports/` | Where report files go |
| `--fail-on` | `high`, `medium`, `none` | `high` | Exit 1 if any finding is at/above this risk |
| `--rules` | YAML file | none | Custom PII types (see `pii_rules.example.yaml`) |
| `--no-ner` | flag | off | Skip names/addresses; much faster |
| `--no-suggestions` | flag | off | Hide fix suggestions (compact terminal output and reports) |

## Sample output

All values are masked. From `spillcheck scan-logs tests/fixtures/prompts.jsonl`:

```
             Template leaks (the app's own prompt template injects PII)
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ Snippet                         ┃ PII type ┃ Records affected ┃ Example (masked) ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ Customer profile: name={PERSON} │ PERSON   │               25 │ J*** S***        │
│ email={EMAIL}                   │ EMAIL    │               15 │ j***@outlook.com │
│ phone={PHONE_IN}                │ PHONE_IN │               14 │ XXXXXX3536       │
│ aadhaar={AADHAAR}               │ AADHAAR  │                9 │ XXXX XXXX 6876   │
│ IFSC={IFSC}                     │ IFSC     │                4 │ KKBK0XXXXXX      │
│ PAN={PAN}                       │ PAN      │                4 │ XXXXXX691K       │
└─────────────────────────────────┴──────────┴──────────────────┴──────────────────┘
                                  Findings (top 50 by risk)
┏━━━━━━━━━━┳━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━┓
┃ Record   ┃ Msg ┃ Origin   ┃ Type        ┃ Value (masked)      ┃ Conf ┃ Risk ┃ Fix          ┃
┡━━━━━━━━━━╇━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━┩
│ req-0014 │ 0   │ template │ AADHAAR     │ XXXX XXXX 6876      │ 1.00 │ High │ fix template │
│ req-0014 │ 1   │ user     │ EMAIL       │ c***@rediffmail.com │ 1.00 │ High │ mask         │
│ req-0028 │ 1   │ user     │ AADHAAR     │ XXXX XXXX 1622      │ 1.00 │ High │ remove       │
│ req-0021 │ 0   │ template │ PAN         │ XXXXXX691K          │ 0.95 │ High │ fix template │
│ req-0008 │ 1   │ user     │ CREDIT_CARD │ XXXX XXXX XXXX 7563 │ 0.90 │ High │ remove       │
  ...
Risk totals: High: 132  Medium: 4  Low: 0
High-risk findings present (--fail-on high): exit code 1.
```

The findings table fits a 100-column terminal; on narrower terminals the Conf and Fix columns are
dropped (both are always in the reports, and "How to fix" still lists every action). Masking rule: show at most the last 4 characters of the identifying part, plus non-identifying
context (email domain, IFSC bank code). Enough to recognise *which* record, not enough to use it.

## Fix suggestions

Every finding gets a rule-based suggestion (deterministic, no LLM). **Nothing is changed:** applying
fixes is the job of the upcoming `fix` command.

| Type | Action | Why | Example |
|---|---|---|---|
| Aadhaar, PAN, card | **remove** | These IDs never need to be in a vector DB or prompt | `XXXX XXXX 0124 → [AADHAAR_REMOVED]` |
| Phone, email | **mask** | Keeps the chunk useful for retrieval | `XXXXXX3536 → keep masked as shown` |
| Person name | **pseudonymise** | A stable `PERSON_1` per person, so answers still read naturally | `R*** S*** → PERSON_1` |
| Address | **generalise** | City/state is useful; street and PIN code locate a house | `6*** → [CITY, STATE]` |
| IFSC | **keep or mask** | Low risk: a bank branch code, not a person | |
| Custom type | `fix:` from your rules YAML (default **mask**) | | |
| PII injected by the prompt template | **fix template** | One code change fixes every request | names the slot, e.g. `phone=` |

On top of the per-finding suggestions, each scan adds **ingestion advice** when more than 10% of a
collection's chunks (or of the log's records) contain PII: fix it once at the source ("add a
redaction step before embedding") instead of finding by finding.

Examples are built **only from the masked value** plus fixed placeholders, never from the raw value
or the surrounding chunk text (which may hold PII the detectors missed). A test checks that
"before → after" together never reveals more characters than the display mask alone.

Output: a `Fix` column in the findings table, a grouped "How to fix" section at the end, and a
`suggestions` section in the Markdown and JSON reports. From
`spillcheck scan-db chroma --path tests/fixtures/chroma_db` at 100 columns:

```
                         How to fix (suggestions only; nothing was changed)
┏━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Action       ┃ Count ┃ Types                     ┃ Why                                           ┃
┡━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ mask         │    47 │ PHONE_IN, EMAIL           │ Keep only what the mask shows; the text stays │
│              │       │                           │ useful for retrieval.                         │
│ remove       │    46 │ PAN, AADHAAR, CREDIT_CARD │ IDs and card numbers never need to be in a    │
│              │       │                           │ vector DB or prompt.                          │
│ pseudonymise │    31 │ PERSON                    │ Stable placeholders (PERSON_1) keep answers   │
│              │       │                           │ readable and link mentions.                   │
│ keep or mask │    17 │ IFSC                      │ Low risk: a bank branch code, not a person.   │
│ generalise   │     6 │ ADDRESS                   │ Keep city/state only; drop street and PIN     │
│              │       │                           │ code.                                         │
└──────────────┴───────┴───────────────────────────┴───────────────────────────────────────────────┘
Ingestion: support_docs: 30% of chunks (60/200) contain PII. Add a redaction step before embedding.
```

`scan-logs` adds the template slots to change in code:

```
Template fixes: drop each slot from the system prompt; look data up server-side by customer ID.
  - Customer profile: name={PERSON}  (25 records)
  - email={EMAIL}  (15 records)
  - phone={PHONE_IN}  (14 records)
  - aadhaar={AADHAAR}  (9 records)
```

## Reports

`--report md,json` writes `spillcheck-<command>-<timestamp>.md` / `.json` into `--out`. Both contain:

- **metadata:** command, target, start time, duration, every flag
- **summary:** chunks/records scanned and with PII, findings per risk level
- **risk by type:** High / Medium / Low counts per PII type
- **findings:** location, type, masked value, confidence, detector, risk, suggested fix (logs also:
  origin, template snippet)
- **template leaks** (logs only)
- **suggestions:** actions with counts, template fixes, ingestion advice (left out with `--no-suggestions`)

Reports are built from one dict in which every value is already masked, so no output format can
leak a raw value. The JSON is stable and `jq`-friendly for CI.

## How risk is scored

**risk = PII severity × exposure**

| Severity | Types | Points |
|---|---|---|
| high | Aadhaar, card, PAN | 3 |
| medium | phone, email, person name, address | 2 |
| low | IFSC | 1 |
| custom | `severity` from your rules YAML | 1-3 |

Exposure points = 1 + 1 if `--exposure public` + 1 if `--llm external` (so 1 to 3).
Score = severity × exposure (1-9): **6-9 High, 3-5 Medium, 1-2 Low**.

| | internal + local | internal + external, or public + local | public + external (default) |
|---|---|---|---|
| high severity | Medium | High | High |
| medium severity | Low | Medium | High |
| low severity | Low | Low | Medium |

**Template PII in prompt logs goes one level higher** (Low → Medium → High): it is a code bug that
leaks data for every customer on every request. Defaults assume the worst case (public chatbot,
external provider); pass the real exposure for your system. The table lives in one place:
`spillcheck/scoring.py`.

## Exit codes (CI)

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (or `--fail-on none`) |
| 1 | At least one finding at or above `--fail-on` (default: any High) |
| 2 | Usage or input error: bad path, unreadable log, unknown report format, missing rules file |

```yaml
# .github/workflows/pii-audit.yml (example)
- run: spillcheck scan-logs logs/prompts.jsonl --exposure public --llm external --fail-on high --report md,json
```

## Accuracy

Measured with `spillcheck evaluate` on the bundled fixtures (documents + prompt messages, 293
ground-truth PII values). A prediction counts if it overlaps a ground-truth span of the same type.

| Type | Precision | Recall | F1 | Found / Total |
|---|---:|---:|---:|---:|
| AADHAAR | 1.00 | 1.00 | 1.00 | 29 / 29 |
| PAN | 1.00 | 1.00 | 1.00 | 30 / 30 |
| PHONE_IN | 1.00 | 1.00 | 1.00 | 54 / 54 |
| IFSC | 1.00 | 1.00 | 1.00 | 25 / 25 |
| EMAIL | 1.00 | 1.00 | 1.00 | 40 / 40 |
| CREDIT_CARD | 1.00 | 1.00 | 1.00 | 19 / 19 |
| PERSON | 0.68 | 0.75 | 0.71 | 50 / 67 |
| ADDRESS | 1.00 | 0.38 | 0.55 | 11 / 29 |
| **ALL** | **0.92** | **0.88** | **0.90** | 258 / 293 |

Read these numbers honestly: the fixtures are synthetic and the fixed-format types were generated
in the formats the detectors expect, so 1.00 there mainly shows that the checksums reject the
deliberate near-misses (wrong-checksum Aadhaar and card numbers, order IDs, timestamps). Real data
will be messier. Names and addresses depend on spaCy's small English model and are the weakest
part. Full table: [docs/accuracy.md](docs/accuracy.md).

## Custom PII types

Copy `pii_rules.example.yaml` to `pii_rules.yaml`, then pass `--rules pii_rules.yaml`:

```yaml
rules:
  - name: EMPLOYEE_ID
    regex: '\bEMP-\d{6}\b'
    severity: medium            # low | medium | high: used for risk scoring
    keywords: [employee, emp id]  # nearby words raise confidence
    fix: mask                     # remove | mask | pseudonymise | generalise | keep (default: mask)
```

## Honest limitations

- Detection can miss PII in unusual formats; names and addresses depend on NER quality
  (`en_core_web_sm` misses many Indian addresses).
- Raw vectors can't be scanned: SpillCheck needs the stored text/metadata of each chunk.
- Only Chroma is supported so far (FAISS and pgvector are on the roadmap).
- Scanning with NER takes a few seconds per few hundred chunks; use `--no-ner` for quick checks.
- Accuracy is measured on synthetic data (see above), not on a real-world corpus yet.

## Roadmap

| # | Milestone | Status |
|---|---|---|
| 1-5 | Fixtures, detectors, Chroma `scan-db`, `scan-logs`, scoring + reports | Done |
| 6 | Fix suggestions: a rule-based recommendation for every finding | Done |
| 7 | `fix` command: backup, diff preview, confirm, redact, re-embed with the same model, audit log | Next |
| 8 | FAISS + pgvector connectors | Planned |
| 9 | Real demo: small RAG app over public data seeded with fake PII; scan → fix → rescan | Planned |

## Development

```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -e ".[dev]"                  # dev includes [embed]
python -m spacy download en_core_web_sm

python tests/fixtures/generate.py       # documents.jsonl, prompts.jsonl, ground_truth.jsonl (seed 42, byte-identical)
python tests/fixtures/build_chroma.py   # tests/fixtures/chroma_db/ (not committed)
pytest -v
spillcheck evaluate
```

## License

MIT. See [LICENSE](LICENSE).
