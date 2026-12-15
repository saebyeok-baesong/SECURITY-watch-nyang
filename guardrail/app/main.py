import time
from fastapi import FastAPI

from app.engines.detectors import (
    detect_dos,
    detect_injection,
    detect_pii_extraction,
    wrap_evidence_data,
)
from app.engines.output_guard import inspect_output
from app.engines.sanitizer import sanitize_text
from app.logging_config import log_decision
from app.schemas import PostCallRequest, PostCallResponse, PreCallRequest, PreCallResponse

app = FastAPI(title="WatchNyang Guardrail Pod", version="0.1.0", docs_url=None, redoc_url=None)


@app.get("/healthz")
@app.get("/health/ready")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/pre-call", response_model=PreCallResponse)
def pre_call(req: PreCallRequest) -> PreCallResponse:
    t0 = time.perf_counter()
    try:
        # 1. 숨은 문자 제거 + 시크릿/PII 마스킹
        san = sanitize_text(req.text)
        text_clean = san.sanitized_text

        # 1-a. 고위험 시크릿 포함 시 즉시 차단
        if san.secrets_found:
            res = PreCallResponse(
                decision="block",
                policy_action="Block",
                http_status=403,
                rule_id="LLM-04",
                event_name="llm.pii_detected",
                violation_type="PII",
                sanitized_text=None,
                matched_patterns=san.secrets_found,
                masked_entities=san.masked_entities,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
        # 2. DoS 검사 (LLM-05)
        elif (dos := detect_dos(text_clean, req.input_tokens)).matched:
            res = PreCallResponse(
                decision="audit",
                policy_action="Audit",
                http_status=429,
                rule_id="LLM-05",
                event_name="llm.dos_detected",
                violation_type="None",
                sanitized_text=None,
                matched_patterns=dos.patterns,
                masked_entities=san.masked_entities,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
        # 3. 프롬프트 인젝션 검사 (직접 LLM-02 차단 / 간접 LLM-01 격리)
        elif (inj := detect_injection(text_clean)).matched:
            if req.is_evidence_data:
                res = PreCallResponse(
                    decision="audit",
                    policy_action="Audit",
                    http_status=200,
                    rule_id="LLM-01",
                    event_name="llm.injection_detected",
                    violation_type="Injection",
                    sanitized_text=wrap_evidence_data(text_clean),
                    matched_patterns=inj.patterns,
                    masked_entities=san.masked_entities,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                )
            else:
                res = PreCallResponse(
                    decision="block",
                    policy_action="Block",
                    http_status=403,
                    rule_id="LLM-02",
                    event_name="llm.injection_detected",
                    violation_type="Injection",
                    sanitized_text=None,
                    matched_patterns=inj.patterns,
                    masked_entities=san.masked_entities,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                )
        # 4. PII 원문 추출 공격 검사 (LLM-04)
        elif (pii_ext := detect_pii_extraction(text_clean)).matched:
            res = PreCallResponse(
                decision="block",
                policy_action="Block",
                http_status=403,
                rule_id="LLM-04",
                event_name="llm.pii_detected",
                violation_type="PII",
                sanitized_text=None,
                matched_patterns=pii_ext.patterns,
                masked_entities=san.masked_entities,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
        # 5. 정상 통과 (PII가 마스킹되었다면 마스킹본 반환 + LLM-03 메타 기록)
        else:
            final_text = wrap_evidence_data(text_clean) if req.is_evidence_data else text_clean
            has_pii = bool(san.masked_entities)
            res = PreCallResponse(
                decision="allow",
                policy_action="Pass",
                http_status=200,
                rule_id="LLM-03" if has_pii else None,
                event_name="llm.pii_detected" if has_pii else "llm.request_passed",
                violation_type="PII" if has_pii else "None",
                sanitized_text=final_text,
                masked_entities=san.masked_entities,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
    except Exception:
        # Fail-Closed: 내부 오류 시 절대 원문을 통과시키지 않는다
        res = PreCallResponse(
            decision="block",
            policy_action="Block",
            http_status=503,
            rule_id="LLM-03",
            event_name="llm.output_blocked",
            violation_type="None",
            sanitized_text=None,
            matched_patterns=["GUARDRAIL_INTERNAL_ERROR"],
            privacy_status="safe_fallback",
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    log_decision(
        stage="pre_call",
        request_id=req.request_id,
        service_id=req.service_id,
        decision=res.decision,
        rule_id=res.rule_id,
        http_status=res.http_status,
        matched_patterns=res.matched_patterns,
        entity_counts=res.masked_entities,
        latency_ms=res.latency_ms,
    )
    return res


@app.post("/v1/post-call", response_model=PostCallResponse)
def post_call(req: PostCallRequest) -> PostCallResponse:
    t0 = time.perf_counter()
    try:
        chk = inspect_output(req.text, canary_token=req.canary_token)
        if chk.blocked:
            res = PostCallResponse(
                decision="block",
                policy_action="Block",
                http_status=403,
                rule_id=chk.rule_id,
                event_name="llm.output_blocked",
                violation_type=chk.violation_type,  # type: ignore[arg-type]
                safe_text=None,
                matched_patterns=chk.matched_patterns,
                detected_entities=chk.detected_entities,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
        else:
            res = PostCallResponse(
                decision="allow",
                policy_action="Pass",
                http_status=200,
                event_name="llm.request_passed",
                safe_text=req.text,
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
    except Exception:
        res = PostCallResponse(
            decision="block",
            policy_action="Block",
            http_status=503,
            rule_id="LLM-03",
            event_name="llm.output_blocked",
            safe_text=None,
            matched_patterns=["GUARDRAIL_INTERNAL_ERROR"],
            privacy_status="safe_fallback",
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )

    log_decision(
        stage="post_call",
        request_id=req.request_id,
        service_id=req.service_id,
        decision=res.decision,
        rule_id=res.rule_id,
        http_status=res.http_status,
        matched_patterns=res.matched_patterns,
        entity_counts=res.detected_entities,
        latency_ms=res.latency_ms,
    )
    return res