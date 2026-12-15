import json

import pytest
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from app import stages
from app.main import app
from app.pipeline import Block, Mask, Pass, Stage

URL = "/beta/litellm_basic_guardrail_api"
SECRET = "홍길동 010-1234-5678"


def body(**extra):
    return {
        "texts": [SECRET, "두 번째"],
        "input_type": "request",
        "request_data": {"user_api_key_alias": "ops-worker", "user_api_key_hash": "h"},
        "litellm_call_id": "call-1",
        "litellm_trace_id": "trace-1",
        **extra,
    }


def client_with(monkeypatch, request_stages=()):
    monkeypatch.setitem(stages.STAGES, "request", tuple(request_stages))
    return TestClient(app)


def test_empty_pipeline_returns_none(monkeypatch):
    with client_with(monkeypatch) as client:
        res = client.post(URL, json=body())
    assert res.status_code == 200
    assert res.json() == {"action": "NONE"}


def test_mask_returns_intervened_with_same_length(monkeypatch):
    mask = Stage("mask", lambda texts: Mask(["[MASKED]" for _ in texts]))
    with client_with(monkeypatch, [mask, Stage("pass", lambda texts: Pass())]) as client:
        res = client.post(URL, json=body())
    assert res.json() == {"action": "GUARDRAIL_INTERVENED", "texts": ["[MASKED]", "[MASKED]"]}


def test_later_stage_sees_masked_texts(monkeypatch):
    seen = []
    mask = Stage("mask", lambda texts: Mask([t.upper() for t in texts]))
    spy = Stage("spy", lambda texts: seen.append(texts) or Pass())
    with client_with(monkeypatch, [mask, spy]) as client:
        client.post(URL, json=body(texts=["a", "b"]))
    assert seen == [["A", "B"]]


def test_block_stops_pipeline(monkeypatch):
    ran = []
    block = Stage("injection", lambda texts: Block("프롬프트 인젝션"))
    after = Stage("after", lambda texts: ran.append(1) or Pass())
    with client_with(monkeypatch, [block, after]) as client:
        res = client.post(URL, json=body())
    assert res.json() == {"action": "BLOCKED", "blocked_reason": "프롬프트 인젝션"}
    assert ran == []


def test_response_stages_are_separate(monkeypatch):
    block = Stage("injection", lambda texts: Block("x"))
    with client_with(monkeypatch, [block]) as client:
        res = client.post(URL, json=body(input_type="response"))
    assert res.json() == {"action": "NONE"}


def test_unknown_keys_are_accepted(monkeypatch):
    extra = {
        "structured_messages": [{"role": "user", "content": SECRET}],
        "images": [],
        "tools": [],
        "something_new": {"a": 1},
    }
    payload = body(**extra)
    payload["request_data"]["user_api_key_team_id"] = "team"
    payload["request_data"]["unknown"] = 1
    with client_with(monkeypatch) as client:
        res = client.post(URL, json=payload)
    assert res.status_code == 200


def test_healthz_ready_after_startup(monkeypatch):
    client = client_with(monkeypatch)
    app.state.ready = False
    assert client.get("/healthz").status_code == 503
    with client:
        assert client.get("/healthz").status_code == 200


def test_metrics_counter_increments(monkeypatch):
    labels = {"input_type": "request", "action": "BLOCKED", "stage": "injection"}
    before = REGISTRY.get_sample_value("guardrail_decisions_total", labels) or 0
    with client_with(monkeypatch, [Stage("injection", lambda texts: Block("x"))]) as client:
        client.post(URL, json=body())
        metrics = client.get("/metrics").text
    assert REGISTRY.get_sample_value("guardrail_decisions_total", labels) == before + 1
    assert "guardrail_latency_seconds_bucket" in metrics


def test_log_line_has_meta_and_no_text(monkeypatch, capsys):
    mask = Stage("pii", lambda texts: Mask(["[MASKED]" for _ in texts]))
    with client_with(monkeypatch, [mask]) as client:
        capsys.readouterr()
        client.post(URL, json=body(structured_messages=[{"role": "user", "content": SECRET}]))
    out = capsys.readouterr().out
    assert SECRET not in out and "[MASKED]" not in out and "두 번째" not in out
    line = json.loads(out.strip().splitlines()[-1])
    assert line == {
        "litellm_call_id": "call-1",
        "litellm_trace_id": "trace-1",
        "input_type": "request",
        "action": "GUARDRAIL_INTERVENED",
        "stage": "pii",
        "latency_ms": pytest.approx(line["latency_ms"]),
        "key_alias": "ops-worker",
    }
