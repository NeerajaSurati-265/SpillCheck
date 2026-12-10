"""Each prompt-log reader yields the common ``LogRecord`` shape."""

import json

import pytest

from spillcheck.logs import LogFormatError, Message, infer_format, read_logs
from tests.conftest import FIXTURES

PROMPTS = FIXTURES / "prompts.jsonl"
LANGSMITH = FIXTURES / "langsmith_export.json"


# --- jsonl ------------------------------------------------------------------
def test_jsonl_fixture():
    records = list(read_logs(PROMPTS, "jsonl"))
    assert len(records) == 100
    first = records[0]
    assert first.id == "req-0001"
    assert first.model == "gpt-4o-mini"
    assert first.timestamp == "2024-06-02T02:26:55Z"
    assert [m.role for m in first.messages] == ["system", "user"]


def test_jsonl_prompt_lines_and_blank_lines(tmp_path):
    path = tmp_path / "p.jsonl"
    path.write_text('{"prompt": "hello there"}\n\n{"id": "x", "prompt": "second"}\n')
    records = list(read_logs(path))
    assert [r.id for r in records] == ["line-1", "x"]
    assert records[0].messages == [Message("prompt", "hello there")]


def test_jsonl_bad_line_reports_line_number(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"prompt": "ok"}\n{not json\n')
    with pytest.raises(LogFormatError, match="line 2"):
        list(read_logs(path))


# --- openai -----------------------------------------------------------------
def test_openai_request_response_and_pairs(tmp_path):
    items = [
        {"id": "a", "model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        {
            "id": "chatcmpl-1",
            "created": 1717300000,
            "model": "gpt-4o",
            "choices": [{"message": {"role": "assistant", "content": "hello"}}],
        },
        {
            "request": {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "be nice"},
                    {"role": "user", "content": [{"type": "text", "text": "part one"}, {"type": "image_url"}]},
                ],
            },
            "response": {"id": "chatcmpl-2", "choices": [{"message": {"role": "assistant", "content": "ok"}}]},
        },
    ]
    path = tmp_path / "openai.json"
    path.write_text(json.dumps(items))

    records = list(read_logs(path, "openai"))
    assert [r.id for r in records] == ["a", "chatcmpl-1", "chatcmpl-2"]
    assert records[1].timestamp == "2024-06-02T03:46:40Z"
    assert records[1].messages == [Message("assistant", "hello")]
    assert records[2].model == "gpt-4o-mini"
    assert [m.role for m in records[2].messages] == ["system", "user", "assistant"]
    assert records[2].messages[1].content == "part one"  # image part ignored


# --- langsmith --------------------------------------------------------------
def test_langsmith_fixture():
    records = {r.id: r for r in read_logs(LANGSMITH, "langsmith")}
    assert len(records) == 6

    assert records["run-0001"].model == "gpt-4o-mini"
    assert records["run-0001"].timestamp == "2024-06-10T09:00:00Z"
    # serialized LangChain objects, nested [[...]]; model from metadata
    assert [m.role for m in records["run-0002"].messages] == ["system", "user"]
    assert records["run-0002"].model == "gpt-4o"
    # {"type": ..., "data": ...} shape, incl. an AI reply
    assert [m.role for m in records["run-0003"].messages] == ["system", "user", "assistant"]
    # inputs.prompt / inputs.prompts
    assert records["run-0004"].messages[0].role == "prompt"
    assert records["run-0005"].messages[0].role == "prompt"


# --- format inference -------------------------------------------------------
def test_infer_format(tmp_path):
    assert infer_format(PROMPTS) == "jsonl"
    assert infer_format(LANGSMITH) == "langsmith"
    openai_file = tmp_path / "x.json"
    openai_file.write_text('[{"messages": []}]')
    assert infer_format(openai_file) == "openai"
    with pytest.raises(LogFormatError, match="--format"):
        infer_format(tmp_path / "logs.txt")


def test_missing_file_is_friendly(tmp_path):
    with pytest.raises(LogFormatError, match="does not exist"):
        read_logs(tmp_path / "nope.jsonl")
