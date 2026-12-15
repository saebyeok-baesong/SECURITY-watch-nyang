import json
import sys
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from app import pipeline, stages
from app.contract import GuardrailRequest, GuardrailResponse

DECISIONS = Counter(
    "guardrail_decisions_total", "가드레일 판정 수", ["input_type", "action", "stage"]
)
LATENCY = Histogram(
    "guardrail_latency_seconds",
    "가드레일 판정 시간",
    ["input_type"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.stages = stages.load()
    app.state.ready = True
    yield
    app.state.ready = False


app = FastAPI(lifespan=lifespan)
app.state.ready = False


@app.get("/healthz")
def healthz() -> Response:
    if not app.state.ready:
        return Response("loading", status_code=503)
    return Response("ok")


@app.get("/metrics")
def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/beta/litellm_basic_guardrail_api", response_model_exclude_none=True)
def guardrail(body: GuardrailRequest, request: Request) -> GuardrailResponse:
    started = time.perf_counter()
    decision = pipeline.run(request.app.state.stages[body.input_type], body.texts)
    elapsed = time.perf_counter() - started

    DECISIONS.labels(body.input_type, decision.action, decision.stage or "none").inc()
    LATENCY.labels(body.input_type).observe(elapsed)
    sys.stdout.write(
        json.dumps(
            {
                "litellm_call_id": body.litellm_call_id,
                "litellm_trace_id": body.litellm_trace_id,
                "input_type": body.input_type,
                "action": decision.action,
                "stage": decision.stage,
                "latency_ms": round(elapsed * 1000, 3),
                "key_alias": body.request_data.user_api_key_alias,
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    sys.stdout.flush()

    match decision.action:
        case "BLOCKED":
            return GuardrailResponse(action="BLOCKED", blocked_reason=decision.reason)
        case "GUARDRAIL_INTERVENED":
            return GuardrailResponse(action="GUARDRAIL_INTERVENED", texts=decision.texts)
        case _:
            return GuardrailResponse(action="NONE")
