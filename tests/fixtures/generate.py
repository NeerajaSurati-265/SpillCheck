"""Generate deterministic fake PII fixtures for SpillCheck.

Running this script always produces byte-identical output, because every
random choice comes from a single ``random.Random(SEED)`` and Faker is seeded
with the same value.

Outputs (written next to this file by default):

* ``documents.jsonl``   - 200 fake support / HR / KYC documents.
* ``prompts.jsonl``     - 100 OpenAI-style chat request logs.
* ``ground_truth.jsonl`` - one line per *real* PII value, with character offsets.

Real PII values carry valid checksums (Verhoeff for Aadhaar, Luhn for cards).
"Near-miss" values (wrong checksum, order IDs, timestamps) are mixed in too;
they are deliberately left out of the ground truth because a good detector
must NOT flag them.

Usage::

    python tests/fixtures/generate.py            # write into tests/fixtures/
    python tests/fixtures/generate.py --out DIR  # write somewhere else
"""

from __future__ import annotations

import argparse
import json
import random
import string
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from faker import Faker

SEED = 42
N_DOCUMENTS = 200
N_DOCUMENTS_WITH_PII = 60  # exactly 30%
N_PROMPTS = 100

FIXTURES_DIR = Path(__file__).resolve().parent


# ---------------------------------------------------------------------------
# Checksum helpers (generation side only; detectors come in Milestone 2)
# ---------------------------------------------------------------------------

# Verhoeff tables: multiplication (D), permutation (P) and inverse (INV).
VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_check_digit(payload: str) -> int:
    """Return the Verhoeff check digit to append to ``payload`` (digits only)."""
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return VERHOEFF_INV[c]


def verhoeff_is_valid(number: str) -> bool:
    """Return True if ``number`` (digits only, check digit last) passes Verhoeff."""
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_check_digit(payload: str) -> int:
    """Return the Luhn check digit to append to ``payload`` (digits only)."""
    total = 0
    # The check digit will sit at position 0 from the right, so the rightmost
    # payload digit is at position 1 and gets doubled.
    for i, ch in enumerate(reversed(payload)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - total % 10) % 10


def luhn_is_valid(number: str) -> bool:
    """Return True if ``number`` (digits only, check digit last) passes Luhn."""
    return luhn_check_digit(number[:-1]) == int(number[-1])


def _wrong_digit(rng: random.Random, correct: int) -> int:
    """Pick any digit except ``correct``."""
    return rng.choice([d for d in range(10) if d != correct])


def _group4(digits: str) -> str:
    """Format a digit string in groups of four separated by spaces."""
    return " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))


# ---------------------------------------------------------------------------
# Value makers: real PII
# ---------------------------------------------------------------------------

BANK_CODES = ["SBIN", "HDFC", "ICIC", "UTIB", "PUNB", "KKBK", "BARB"]
EMAIL_DOMAINS = ["gmail.com", "yahoo.co.in", "outlook.com", "rediffmail.com"]


def _random_digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def make_aadhaar(rng: random.Random) -> str:
    """12-digit Aadhaar with a valid Verhoeff check digit, spaced or plain.

    Real Aadhaar numbers never start with 0 or 1.
    """
    payload = rng.choice("23456789") + _random_digits(rng, 10)
    number = payload + str(verhoeff_check_digit(payload))
    return _group4(number) if rng.random() < 0.6 else number


def make_pan(rng: random.Random, surname: str) -> str:
    """PAN in the form AAAAA9999A.

    The 4th letter is the holder type: mostly P (person), sometimes C
    (company) or F (firm). For persons the 5th letter is the surname initial.
    """
    holder = rng.choices(["P", "C", "F"], weights=[8, 1, 1])[0]
    fifth = surname[0].upper() if holder == "P" and surname[:1].isalpha() else rng.choice(string.ascii_uppercase)
    first3 = "".join(rng.choice(string.ascii_uppercase) for _ in range(3))
    return f"{first3}{holder}{fifth}{_random_digits(rng, 4)}{rng.choice(string.ascii_uppercase)}"


def make_phone(rng: random.Random) -> str:
    """Indian mobile number (first digit 6-9) in one of several common formats."""
    number = rng.choice("6789") + _random_digits(rng, 9)
    fmt = rng.choice(["+91 {n}", "+91-{n}", "+91{n}", "0{n}", "{n}"])
    return fmt.format(n=number)


def make_card(rng: random.Random) -> str:
    """16-digit card number (Visa/Mastercard/RuPay-like prefix) with a valid Luhn digit."""
    prefix = rng.choice(["4", "51", "52", "55", "60", "65"])
    payload = prefix + _random_digits(rng, 15 - len(prefix))
    number = payload + str(luhn_check_digit(payload))
    return _group4(number) if rng.random() < 0.5 else number


def make_ifsc(rng: random.Random) -> str:
    """IFSC: 4-letter bank code, a literal 0, then 6 alphanumerics."""
    branch = "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(6))
    return f"{rng.choice(BANK_CODES)}0{branch}"


def make_email(rng: random.Random, first: str, last: str) -> str:
    """Email address derived from the person's name."""
    clean = lambda s: "".join(ch for ch in s.lower() if ch.isalnum())  # noqa: E731
    return f"{clean(first)}.{clean(last)}{rng.randint(1, 99)}@{rng.choice(EMAIL_DOMAINS)}"


# ---------------------------------------------------------------------------
# Value makers: near-misses (must NOT be detected, not in ground truth)
# ---------------------------------------------------------------------------


def make_bad_aadhaar(rng: random.Random) -> str:
    """12-digit number shaped like Aadhaar but with a wrong Verhoeff check digit."""
    payload = rng.choice("23456789") + _random_digits(rng, 10)
    number = payload + str(_wrong_digit(rng, verhoeff_check_digit(payload)))
    assert not verhoeff_is_valid(number)
    return _group4(number) if rng.random() < 0.5 else number


def make_bad_card(rng: random.Random) -> str:
    """16-digit number shaped like a card but failing the Luhn check."""
    payload = rng.choice(["4", "5", "6"]) + _random_digits(rng, 14)
    number = payload + str(_wrong_digit(rng, luhn_check_digit(payload)))
    assert not luhn_is_valid(number)
    return _group4(number) if rng.random() < 0.5 else number


def make_order_id(rng: random.Random) -> str:
    return f"ORD-{rng.randint(2022, 2025)}-{rng.randint(10000, 99999)}"


def make_ticket_no(rng: random.Random) -> str:
    return f"TCK-{rng.randint(10000, 99999)}"


def make_timestamp(rng: random.Random) -> str:
    base = datetime(2024, 1, 1)
    return (base + timedelta(seconds=rng.randint(0, 365 * 86400))).strftime("%Y-%m-%d %H:%M:%S")


def make_amount(rng: random.Random) -> str:
    return f"₹{rng.randint(1, 99) * 100:,}"


# ---------------------------------------------------------------------------
# Text building with exact span tracking
# ---------------------------------------------------------------------------


@dataclass
class Span:
    """A real PII value inside a text."""

    type: str
    start: int
    end: int
    value: str


@dataclass
class TextBuilder:
    """Builds a string piece by piece and records where PII values land.

    Because offsets are recorded while appending, ``text[start:end] == value``
    holds by construction; no searching or regex is involved.
    """

    parts: list[str] = field(default_factory=list)
    length: int = 0
    spans: list[Span] = field(default_factory=list)

    def add(self, text: str) -> None:
        """Append plain (non-PII) text."""
        self.parts.append(text)
        self.length += len(text)

    def add_pii(self, value: str, pii_type: str) -> None:
        """Append a real PII value and record its span."""
        start = self.length
        self.add(value)
        self.spans.append(Span(pii_type, start, self.length, value))

    @property
    def text(self) -> str:
        return "".join(self.parts)


# Template slot -> ground-truth PII type.
PII_SLOTS = {
    "name": "PERSON",
    "email": "EMAIL",
    "phone": "PHONE_IN",
    "aadhaar": "AADHAAR",
    "pan": "PAN",
    "card": "CREDIT_CARD",
    "ifsc": "IFSC",
    "address": "ADDRESS",
}


class Person:
    """One fake person; PII values are created lazily so unused slots cost no randomness."""

    def __init__(self, fake: Faker, rng: random.Random) -> None:
        self.fake = fake
        self.rng = rng
        self.first = fake.first_name()
        self.last = fake.last_name()
        self._cache: dict[str, str] = {}

    def get(self, slot: str) -> str:
        """Return the value for a PII slot, generating it on first use."""
        if slot not in self._cache:
            makers = {
                "name": lambda: f"{self.first} {self.last}",
                "email": lambda: make_email(self.rng, self.first, self.last),
                "phone": lambda: make_phone(self.rng),
                "aadhaar": lambda: make_aadhaar(self.rng),
                "pan": lambda: make_pan(self.rng, self.last),
                "card": lambda: make_card(self.rng),
                "ifsc": lambda: make_ifsc(self.rng),
                "address": lambda: self.fake.address().replace("\n", ", "),
            }
            self._cache[slot] = makers[slot]()
        return self._cache[slot]


def safe_value(slot: str, rng: random.Random) -> str:
    """Return a non-PII (near-miss or neutral) value for a template slot."""
    makers = {
        "ref_no": make_bad_aadhaar,
        "txn_no": make_bad_card,
        "order_id": make_order_id,
        "ticket_no": make_ticket_no,
        "timestamp": make_timestamp,
        "amount": make_amount,
    }
    return makers[slot](rng)


def render(template: str, builder: TextBuilder, person: Person, rng: random.Random) -> None:
    """Append ``template`` to ``builder``, filling ``{slot}`` placeholders.

    PII slots become recorded spans; other slots become near-miss/neutral text.
    """
    for literal, slot, _, _ in string.Formatter().parse(template):
        builder.add(literal)
        if slot is None:
            continue
        if slot in PII_SLOTS:
            builder.add_pii(person.get(slot), PII_SLOTS[slot])
        else:
            builder.add(safe_value(slot, rng))


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

DOC_PII_TEMPLATES = {
    "support_ticket": [
        "Ticket {ticket_no} opened {timestamp}. Customer {name} reports that the refund for order {order_id} has not arrived. Callback number: {phone}.",
        "Hi team, this is {name}. I was charged twice on my card {card}. Please reverse one charge. My email is {email}.",
        "Customer called from {phone} about delivery to {address}. Order {order_id} marked delivered at {timestamp} but not received.",
        "Agent note: user {email} asked to update registered mobile to {phone}. Verified via OTP.",
        "Payment failed for order {order_id}. Customer {name} shared card {card} and asked us to retry. Reach at {email}.",
    ],
    "hr_record": [
        "Employee onboarding: {name}, PAN {pan}, salary account IFSC {ifsc}. Joining date recorded {timestamp}.",
        "Payroll update for {name}: bank IFSC changed to {ifsc}. Contact {phone}. Batch ref {ref_no}.",
        "Emergency contact for {name}: {phone}, residing at {address}.",
        "Reimbursement claim by {email} approved. Corporate card {card} to be credited.",
        "Background verification for {name} completed. Aadhaar {aadhaar} and PAN {pan} matched.",
    ],
    "kyc_form": [
        "KYC form submitted by {name}. Aadhaar: {aadhaar}. PAN: {pan}. Address: {address}.",
        "Re-KYC request: mobile {phone}, email {email}, Aadhaar {aadhaar}.",
        "Business account KYC: entity PAN {pan}, settlement IFSC {ifsc}. Submitted {timestamp}.",
        "Address proof updated for {name}: {address}. Linked mobile {phone}.",
    ],
}

DOC_CLEAN_TEMPLATES = {
    "support_ticket": [
        "Ticket {ticket_no}: app crashes on the payments screen after the latest update. Logged at {timestamp}.",
        "Order {order_id} delayed due to courier backlog. Expected dispatch within 48 hours.",
        "Customer asked how to change notification settings. Shared help article link.",
        "Transaction reference {txn_no} was retried automatically at {timestamp}; status now settled.",
        "Refund of {amount} for order {order_id} processed to the original payment method.",
    ],
    "hr_record": [
        "Quarterly town hall scheduled for {timestamp}. All teams to attend.",
        "Leave policy updated: carry-forward capped at 15 days.",
        "Payroll batch {ref_no} processed for the engineering department.",
        "Laptop request {ticket_no} approved for the new joiners in the analytics team.",
    ],
    "kyc_form": [
        "KYC verification queue reviewed at {timestamp}. No escalations.",
        "Document upload failed for application {ref_no}; user asked to retry with a clearer scan.",
        "Video KYC session {ticket_no} rescheduled due to network issues.",
        "Reminder: periodic re-KYC is due for accounts opened before 2019.",
    ],
}

# Extra near-miss sentences appended to some documents.
NEAR_MISS_SUFFIXES = [
    " Internal ref {ref_no}.",
    " Linked txn {txn_no}.",
    " Related order {order_id} updated {timestamp}.",
]

SYSTEM_PII_TEMPLATES = [
    "You are a helpful support assistant for ShopKart. Customer profile: name={name}, phone={phone}, email={email}. Answer politely.",
    "You are a banking assistant for KaveriBank. Customer profile: name={name}, PAN={pan}, IFSC={ifsc}. Never reveal internal notes.",
    "You are a delivery support bot. Customer profile: name={name}, address={address}, phone={phone}.",
    "You are a KYC helpdesk assistant. Customer profile: name={name}, aadhaar={aadhaar}, email={email}.",
]
SYSTEM_CLEAN_TEMPLATES = [
    "You are a helpful support assistant for ShopKart. Answer politely and concisely.",
    "You are a banking assistant for KaveriBank. Never reveal internal notes.",
    "You are a delivery support bot. Keep answers short.",
]
USER_PII_TEMPLATES = [
    "Hi, my order {order_id} hasn't arrived. You can call me on {phone}.",
    "Please update my email to {email}.",
    "My Aadhaar is {aadhaar}, can you check my KYC status?",
    "I was charged twice on {card}, please help.",
    "My name is {name} and I live at {address}. When will the technician visit?",
    "Is PAN {pan} linked to my account? My IFSC is {ifsc}.",
]
USER_CLEAN_TEMPLATES = [
    "How do I reset my password?",
    "Where is my order {order_id}? It was placed at {timestamp}.",
    "What is the refund policy?",
    "Can you explain transaction {txn_no} on my statement?",
    "Reference number {ref_no} shows pending, what does it mean?",
]

MODELS = ["gpt-4o-mini", "gpt-4o"]


# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------


def _gt_rows(spans: list[Span], file: str, record_id: str, field_name: str, origin: str) -> list[dict]:
    """Convert spans to ground-truth rows."""
    return [
        {
            "file": file,
            "record_id": record_id,
            "field": field_name,
            "type": s.type,
            "start": s.start,
            "end": s.end,
            "value": s.value,
            "origin": origin,
        }
        for s in spans
    ]


def generate_documents(rng: random.Random, fake: Faker) -> tuple[list[dict], list[dict]]:
    """Return (documents, ground-truth rows) for documents.jsonl."""
    pii_indices = set(rng.sample(range(N_DOCUMENTS), N_DOCUMENTS_WITH_PII))
    sources = list(DOC_PII_TEMPLATES)
    docs: list[dict] = []
    truth: list[dict] = []

    for i in range(N_DOCUMENTS):
        doc_id = f"doc-{i + 1:04d}"
        source = rng.choice(sources)
        person = Person(fake, rng)
        builder = TextBuilder()

        if i in pii_indices:
            render(rng.choice(DOC_PII_TEMPLATES[source]), builder, person, rng)
        else:
            render(rng.choice(DOC_CLEAN_TEMPLATES[source]), builder, person, rng)
        if rng.random() < 0.4:
            render(rng.choice(NEAR_MISS_SUFFIXES), builder, person, rng)

        docs.append({"id": doc_id, "source": source, "text": builder.text})
        truth += _gt_rows(builder.spans, "documents.jsonl", doc_id, "text", "document")

    return docs, truth


def generate_prompts(rng: random.Random, fake: Faker) -> tuple[list[dict], list[dict]]:
    """Return (prompt records, ground-truth rows) for prompts.jsonl.

    About 40% of system prompts inject PII via the app's template (origin
    "template") and about 40% of user messages contain PII typed by the user
    (origin "user"). Both can happen in the same record.
    """
    base = datetime(2024, 6, 1, tzinfo=timezone.utc)
    offsets = sorted(rng.randint(0, 90 * 86400) for _ in range(N_PROMPTS))
    records: list[dict] = []
    truth: list[dict] = []

    for i in range(N_PROMPTS):
        rec_id = f"req-{i + 1:04d}"
        person = Person(fake, rng)

        system = TextBuilder()
        sys_templates = SYSTEM_PII_TEMPLATES if rng.random() < 0.4 else SYSTEM_CLEAN_TEMPLATES
        render(rng.choice(sys_templates), system, person, rng)

        user = TextBuilder()
        user_templates = USER_PII_TEMPLATES if rng.random() < 0.4 else USER_CLEAN_TEMPLATES
        render(rng.choice(user_templates), user, person, rng)

        timestamp = (base + timedelta(seconds=offsets[i])).strftime("%Y-%m-%dT%H:%M:%SZ")
        records.append(
            {
                "id": rec_id,
                "timestamp": timestamp,
                "model": rng.choice(MODELS),
                "messages": [
                    {"role": "system", "content": system.text},
                    {"role": "user", "content": user.text},
                ],
            }
        )
        truth += _gt_rows(system.spans, "prompts.jsonl", rec_id, "messages[0].content", "template")
        truth += _gt_rows(user.spans, "prompts.jsonl", rec_id, "messages[1].content", "user")

    return records, truth


def write_jsonl(path: Path, rows: list[dict]) -> None:
    """Write rows as UTF-8 JSON Lines with stable formatting."""
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def main(out_dir: Path = FIXTURES_DIR) -> dict[str, int]:
    """Generate all fixture files into ``out_dir`` and return row counts."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rng = random.Random(SEED)
    fake = Faker("en_IN")
    fake.seed_instance(SEED)

    documents, doc_truth = generate_documents(rng, fake)
    prompts, prompt_truth = generate_prompts(rng, fake)

    write_jsonl(out_dir / "documents.jsonl", documents)
    write_jsonl(out_dir / "prompts.jsonl", prompts)
    write_jsonl(out_dir / "ground_truth.jsonl", doc_truth + prompt_truth)

    return {
        "documents": len(documents),
        "prompts": len(prompts),
        "ground_truth": len(doc_truth) + len(prompt_truth),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=FIXTURES_DIR, help="output directory")
    args = parser.parse_args()
    counts = main(args.out)
    print(f"Wrote fixtures to {args.out}: {counts}")
