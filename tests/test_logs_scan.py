"""Origin classification and cross-record template detection (regex only: fast)."""

from spillcheck.logs.record import LogRecord, Message
from spillcheck.logs.scan import scan_records, snippet_before

# Fake emails; the template label before them is "email=".
EMAILS = ["asha.rao@example.com", "vikram.n@example.org", "meena.k@example.net"]


def _record(i: int, system: str, user: str = "What is the refund policy?") -> LogRecord:
    return LogRecord(f"r{i}", None, None, [Message("system", system), Message("user", user)])


def _scan(records, **kwargs):
    return scan_records(records, use_ner=False, **kwargs)


def test_snippet_before_keeps_last_clause():
    text = "You are a bot. Customer profile: tier=gold, email=a@b.com"
    assert snippet_before(text, text.index("a@b"), 0) == "email="
    text = "You are a bot. Customer profile: email=a@b.com"
    assert snippet_before(text, text.index("a@b"), 0) == "Customer profile: email="
    assert snippet_before("a@b.com", 0, 0) is None


def test_repeated_snippet_with_different_values_is_a_template_leak():
    records = [_record(i, f"You are a bot. Customer profile: email={e}.") for i, e in enumerate(EMAILS)]
    result = _scan(records)

    assert len(result.template_leaks) == 1
    leak = result.template_leaks[0]
    assert leak.snippet == "Customer profile: email={EMAIL}"
    assert leak.records == {"r0", "r1", "r2"}
    assert leak.example_masked == "a***@example.com"
    assert all(f.origin == "template" and f.snippet == leak.snippet for f in result.findings)


def test_too_few_records_is_not_a_leak():
    records = [_record(i, f"Profile: email={e}.") for i, e in enumerate(EMAILS[:2])]
    result = _scan(records)
    assert result.template_leaks == []
    # still template by the role rule: users can't write system prompts
    assert all(f.origin == "template" and f.snippet is None for f in result.findings)


def test_min_records_is_configurable():
    records = [_record(i, f"Profile: email={e}.") for i, e in enumerate(EMAILS[:2])]
    assert len(_scan(records, min_records=2).template_leaks) == 1


def test_same_value_everywhere_is_a_constant_not_a_leak():
    records = [_record(i, "Escalate to support=help@shopkart.example.com.") for i in range(5)]
    assert _scan(records).template_leaks == []


def test_user_and_model_output_origins():
    record = LogRecord(
        "r1",
        None,
        None,
        [
            Message("system", "You are a bot."),
            Message("user", "Please update my email to asha.rao@example.com"),
            Message("assistant", "Done, asha.rao@example.com is now on file."),
        ],
    )
    result = _scan([record])
    assert sorted(f.origin for f in result.findings) == ["model_output", "user"]
    assert result.records_with_pii == 1


def test_bare_prompts_are_upgraded_when_a_snippet_repeats():
    records = [
        LogRecord(f"p{i}", None, None, [Message("prompt", f"Customer email={e}. Q: hi")]) for i, e in enumerate(EMAILS)
    ]
    result = _scan(records)
    assert {f.origin for f in result.findings} == {"template"}

    single = _scan([LogRecord("p", None, None, [Message("prompt", "my email is asha.rao@example.com")])])
    assert single.findings[0].origin == "user"


def test_user_messages_never_form_template_leaks():
    records = [_record(i, "You are a bot.", f"Update my email={e}") for i, e in enumerate(EMAILS)]
    result = _scan(records)
    assert result.template_leaks == []
    assert {f.origin for f in result.findings} == {"user"}
