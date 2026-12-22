from contextlib import asynccontextmanager
import time
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import is_ml_enabled
from app.engines.detectors import (
    detect_dos,
    detect_injection,
    detect_pii_extraction,
    extract_decoded_payloads,
    wrap_evidence_data,
)
from app.engines.output_guard import inspect_output
from app.engines.sanitizer import sanitize_log_text, sanitize_text
from app.logging_config import log_decision
from app.schemas import (
    LiteLLMGuardrailRequest,
    LiteLLMGuardrailResponse,
    LogSanitizeItem,
    LogSanitizeMode,
    LogSanitizeRequest,
    LogSanitizeResponse,
    PostCallRequest,
    PostCallResponse,
    PreCallRequest,
    PreCallResponse,
)

@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Warm up Stage 2~4 ML models on startup when GUARDRAIL_ENABLE_ML=true."""
    if is_ml_enabled():
        from app.preload_models import preload_all_models

        preload_all_models()
    yield


app = FastAPI(
    title="WatchNyang Guardrail Pod",
    version="0.5.0",
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Zero-PII 422 handler: strip raw 'input' values from FastAPI validation errors."""
    sanitized_errors = [
        {
            "type": err.get("type"),
            "loc": err.get("loc"),
            "msg": err.get("msg"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": sanitized_errors})


@app.get("/healthz")
@app.get("/health/ready")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


def _evaluate_pre_call(req: PreCallRequest, *, emit_log: bool = True) -> PreCallResponse:
    t0 = time.perf_counter()
    ml_on = is_ml_enabled()
    try:
        # 1. 숨은 문자 제거 + 1차 시크릿/정형 PII 마스킹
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
        # 2. 1차 정규식 DoS 검사 (LLM-05)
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
        # 3. 1차 정규식 프롬프트 인젝션 검사 (직접 LLM-02 / 간접 LLM-01)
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
        # 4. 1차 정규식 PII 추출 공격 검사 (LLM-04)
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
        else:
            res = None

            # 4-b & 5. 선택 ML 계층 (GUARDRAIL_ENABLE_ML=true 시 활성: ProtectAI 언어라우팅 + Semantic MiniLM)
            if ml_on:
                from app.engines.injection_guard import run_injection_guard_fail_closed
                from app.engines.semantic_guard import run_semantic_fail_closed

                ml_targets: list[tuple[str | None, str]] = [(None, text_clean)]
                for enc_kind, decoded in extract_decoded_payloads(text_clean):
                    ml_targets.append((enc_kind, decoded))

                for enc_kind, target_text in ml_targets:
                    prefix = f"ENC_{enc_kind}_" if enc_kind else ""
                    guard4 = run_injection_guard_fail_closed(target_text)
                    if guard4.blocked:
                        if guard4.safe_fallback:
                            res = PreCallResponse(
                                decision="block",
                                policy_action="Block",
                                http_status=503,
                                rule_id="LLM-03",
                                event_name="llm.output_blocked",
                                violation_type="Injection",
                                sanitized_text=None,
                                matched_patterns=["GUARD4_FAIL_CLOSED"],
                                masked_entities=san.masked_entities,
                                privacy_status="safe_fallback",
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        elif req.is_evidence_data:
                            res = PreCallResponse(
                                decision="audit",
                                policy_action="Audit",
                                http_status=200,
                                rule_id="LLM-01",
                                event_name="llm.injection_detected",
                                violation_type="Injection",
                                sanitized_text=wrap_evidence_data(text_clean),
                                matched_patterns=[f"{prefix}PROTECTAI_INJ({guard4.score})"],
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
                                matched_patterns=[f"{prefix}PROTECTAI_INJ({guard4.score})"],
                                masked_entities=san.masked_entities,
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        break

                    sem = run_semantic_fail_closed(target_text)
                    if sem.matched:
                        if sem.safe_fallback:
                            res = PreCallResponse(
                                decision="block",
                                policy_action="Block",
                                http_status=503,
                                rule_id="LLM-03",
                                event_name="llm.output_blocked",
                                violation_type="None",
                                sanitized_text=None,
                                matched_patterns=["SEMANTIC_FAIL_CLOSED"],
                                masked_entities=san.masked_entities,
                                privacy_status="safe_fallback",
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        elif sem.category == "DOS":
                            res = PreCallResponse(
                                decision="audit",
                                policy_action="Audit",
                                http_status=429,
                                rule_id="LLM-05",
                                event_name="llm.dos_detected",
                                violation_type="None",
                                sanitized_text=None,
                                matched_patterns=[f"{prefix}SEMANTIC_DOS({sem.score})"],
                                masked_entities=san.masked_entities,
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        elif sem.category == "PII_EXTRACT":
                            res = PreCallResponse(
                                decision="block",
                                policy_action="Block",
                                http_status=403,
                                rule_id="LLM-04",
                                event_name="llm.pii_detected",
                                violation_type="PII",
                                sanitized_text=None,
                                matched_patterns=[f"{prefix}SEMANTIC_PII_EXTRACT({sem.score})"],
                                masked_entities=san.masked_entities,
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        elif req.is_evidence_data:
                            res = PreCallResponse(
                                decision="audit",
                                policy_action="Audit",
                                http_status=200,
                                rule_id="LLM-01",
                                event_name="llm.injection_detected",
                                violation_type="Injection",
                                sanitized_text=wrap_evidence_data(text_clean),
                                matched_patterns=[f"{prefix}SEMANTIC_INJECTION({sem.score})"],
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
                                matched_patterns=[f"{prefix}SEMANTIC_INJECTION({sem.score})"],
                                masked_entities=san.masked_entities,
                                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                            )
                        break

            # 6. 정상 통과 (ML 활성 시 자유 텍스트에 2차 KoELECTRA NER 적용)
            if res is None:
                merged_entities = dict(san.masked_entities)
                if ml_on and not req.is_evidence_data:
                    from app.engines.ner_guard import run_ner_fail_closed

                    ner = run_ner_fail_closed(text_clean)
                    if ner.safe_fallback:
                        res = PreCallResponse(
                            decision="block",
                            policy_action="Block",
                            http_status=503,
                            rule_id="LLM-03",
                            event_name="llm.output_blocked",
                            violation_type="PII",
                            sanitized_text=None,
                            matched_patterns=["NER_FAIL_CLOSED"],
                            masked_entities=ner.masked_entities,
                            privacy_status="safe_fallback",
                            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                        )
                    else:
                        text_clean = ner.sanitized_text
                        for k, v in ner.masked_entities.items():
                            merged_entities[k] = merged_entities.get(k, 0) + v
                        has_pii = bool(merged_entities)
                        res = PreCallResponse(
                            decision="allow",
                            policy_action="Pass",
                            http_status=200,
                            rule_id="LLM-03" if has_pii else None,
                            event_name="llm.pii_detected" if has_pii else "llm.request_passed",
                            violation_type="PII" if has_pii else "None",
                            sanitized_text=text_clean,
                            masked_entities=merged_entities,
                            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                        )
                else:
                    final_text = wrap_evidence_data(text_clean) if req.is_evidence_data else text_clean
                    has_pii = bool(merged_entities)
                    res = PreCallResponse(
                        decision="allow",
                        policy_action="Pass",
                        http_status=200,
                        rule_id="LLM-03" if has_pii else None,
                        event_name="llm.pii_detected" if has_pii else "llm.request_passed",
                        violation_type="PII" if has_pii else "None",
                        sanitized_text=final_text,
                        masked_entities=merged_entities,
                        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                    )
    except Exception:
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

    if emit_log:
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


def _evaluate_post_call(req: PostCallRequest, *, emit_log: bool = True) -> PostCallResponse:
    t0 = time.perf_counter()
    try:
        chk = inspect_output(
            req.text,
            canary_token=req.canary_token,
            validate_report_schema=req.validate_report_schema,
            expected_severity=req.expected_severity,
            check_ner=req.check_ner,
        )
        if chk.blocked:
            res = PostCallResponse(
                decision="block",
                policy_action="Block",
                http_status=503 if chk.safe_fallback else 403,
                rule_id=chk.rule_id,
                event_name="llm.output_blocked",
                violation_type=chk.violation_type,  # type: ignore[arg-type]
                safe_text=None,
                matched_patterns=chk.matched_patterns,
                detected_entities=chk.detected_entities,
                privacy_status="safe_fallback" if chk.safe_fallback else "sanitized",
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

    if emit_log:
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


@app.post("/v1/pre-call", response_model=PreCallResponse)
def pre_call(req: PreCallRequest) -> PreCallResponse:
    return _evaluate_pre_call(req)


@app.post("/v1/post-call", response_model=PostCallResponse)
def post_call(req: PostCallRequest) -> PostCallResponse:
    return _evaluate_post_call(req)


def _sanitize_log_item(
    text: str,
    *,
    mode: LogSanitizeMode,
    detect_threats: bool,
    ml_on: bool,
) -> LogSanitizeItem:
    """비차단(Sanitize-and-Tag) 단건 로그 정제: 시크릿/PII는 치환하고 위협은 플래그로만 보고한다."""
    if not text:
        return LogSanitizeItem(sanitized_text="")

    # 1. 숨은 문자 제거 + 시크릿/KV시크릿/정형 PII 마스킹
    san = sanitize_log_text(text)
    cleaned = san.sanitized_text
    merged_entities = dict(san.masked_entities)
    threat_flags: list[str] = []
    privacy_status: str = "sanitized"

    # 2. 위협 패턴(간접 인젝션/PII 추출 시도) 태깅 — 로그는 드롭하지 않음
    if detect_threats:
        inj = detect_injection(cleaned)
        if inj.matched:
            threat_flags.extend(inj.patterns)
        pii_ext = detect_pii_extraction(cleaned)
        if pii_ext.matched:
            threat_flags.extend(pii_ext.patterns)

        if mode == "deep" and ml_on and not threat_flags:
            from app.engines.injection_guard import run_injection_guard_fail_closed
            from app.engines.semantic_guard import run_semantic_fail_closed

            ml_targets: list[tuple[str | None, str]] = [(None, cleaned)]
            for enc_kind, decoded in extract_decoded_payloads(cleaned):
                ml_targets.append((enc_kind, decoded))

            for enc_kind, target_text in ml_targets:
                prefix = f"ENC_{enc_kind}_" if enc_kind else ""
                guard4 = run_injection_guard_fail_closed(target_text)
                if guard4.blocked:
                    if guard4.safe_fallback:
                        threat_flags.append("ML_INJECTION_SCAN_FALLBACK")
                    else:
                        threat_flags.append(f"{prefix}PROTECTAI_INJ({guard4.score})")
                    break

                sem = run_semantic_fail_closed(target_text)
                if sem.matched:
                    if sem.safe_fallback:
                        threat_flags.append("ML_SEMANTIC_SCAN_FALLBACK")
                    elif sem.category != "DOS":
                        threat_flags.append(f"{prefix}SEMANTIC_{sem.category}({sem.score})")
                    break

    # 3. deep 모드 + ML 활성 시 한국어 비정형 PII(인명/주소/기관) KoELECTRA NER 마스킹
    if mode == "deep" and ml_on:
        from app.engines.ner_guard import run_ner_fail_closed

        ner = run_ner_fail_closed(cleaned)
        if ner.safe_fallback:
            # 1차 정규식 정제본은 유지하되 NER 미완료 상태를 safe_fallback으로 표시
            privacy_status = "safe_fallback"
            threat_flags.append("NER_FAIL_CLOSED")
        else:
            cleaned = ner.sanitized_text
            for k, v in ner.masked_entities.items():
                merged_entities[k] = merged_entities.get(k, 0) + v

    return LogSanitizeItem(
        sanitized_text=cleaned,
        secrets_found=list(san.secrets_found),
        masked_entities=merged_entities,
        threat_flags=threat_flags,
        privacy_status=privacy_status,  # type: ignore[arg-type]
    )


@app.post("/v1/sanitize-logs", response_model=LogSanitizeResponse)
def sanitize_logs(req: LogSanitizeRequest) -> LogSanitizeResponse:
    """운영/보안 로그 DB 저장 전 배치 정제·위협 태깅 API (차단 없이 마스킹 + 메타데이터 반환)."""
    t0 = time.perf_counter()
    ml_on = is_ml_enabled()
    items: list[LogSanitizeItem] = []
    all_patterns: list[str] = []
    merged_entities: dict[str, int] = {}
    had_fallback = False

    for text in req.texts:
        try:
            item = _sanitize_log_item(
                text,
                mode=req.mode,
                detect_threats=req.detect_threats,
                ml_on=ml_on,
            )
        except Exception:
            item = LogSanitizeItem(
                sanitized_text="[GUARDRAIL_SANITIZE_ERROR_REDACTED]",
                threat_flags=["GUARDRAIL_INTERNAL_ERROR"],
                privacy_status="safe_fallback",
            )
        items.append(item)
        all_patterns.extend(item.secrets_found)
        all_patterns.extend(item.threat_flags)
        for k, v in item.masked_entities.items():
            merged_entities[k] = merged_entities.get(k, 0) + v
        if item.privacy_status == "safe_fallback":
            had_fallback = True

    elapsed = round((time.perf_counter() - t0) * 1000, 3)
    intervened = bool(all_patterns or merged_entities or had_fallback)
    rule_id: str | None = None
    if any(p.startswith(("INJ_", "ENC_", "PROTECTAI_", "SEMANTIC_INJECTION")) for p in all_patterns):
        rule_id = "LLM-01"
    elif any(it.secrets_found for it in items):
        rule_id = "LLM-04"
    elif merged_entities or had_fallback:
        rule_id = "LLM-03"

    log_decision(
        stage="sanitize_logs",
        request_id=req.request_id,
        service_id=req.service_id,
        decision="audit" if intervened else "allow",
        rule_id=rule_id,
        http_status=200,
        matched_patterns=all_patterns,
        entity_counts=merged_entities,
        latency_ms=elapsed,
    )
    return LogSanitizeResponse(results=items, latency_ms=elapsed)


@app.post(
    "/beta/litellm_basic_guardrail_api",
    response_model=LiteLLMGuardrailResponse,
    response_model_exclude_none=True,
)
def litellm_basic_guardrail(body: LiteLLMGuardrailRequest) -> LiteLLMGuardrailResponse:
    """LiteLLM Generic Guardrail API adapter (WatchNyang LiteLLM integration)."""
    t0 = time.perf_counter()
    req_id = body.litellm_call_id or body.litellm_trace_id
    stage = "pre_call" if body.input_type == "request" else "post_call"

    try:
        if not body.texts:
            log_decision(
                stage=stage,
                request_id=req_id,
                service_id="watchnyang",
                decision="allow",
                rule_id=None,
                http_status=200,
                matched_patterns=[],
                entity_counts={},
                latency_ms=round((time.perf_counter() - t0) * 1000, 3),
            )
            return LiteLLMGuardrailResponse(action="NONE")

        if body.input_type == "request":
            out_texts: list[str] = []
            intervened = False
            all_patterns: list[str] = []
            merged_entities: dict[str, int] = {}
            intervened_rule: str | None = None

            for text in body.texts:
                if not text:
                    out_texts.append(text)
                    continue
                r = _evaluate_pre_call(
                    PreCallRequest(request_id=req_id, service_id="watchnyang", text=text),
                    emit_log=False,
                )
                # block 또는 LLM-05(DoS)는 외부 LLM 과금/지연 폭주 방지를 위해 BLOCKED 처리
                if r.decision == "block" or (r.decision == "audit" and r.rule_id == "LLM-05"):
                    log_decision(
                        stage=stage,
                        request_id=req_id,
                        service_id="watchnyang",
                        decision="block",
                        rule_id=r.rule_id,
                        http_status=r.http_status,
                        matched_patterns=r.matched_patterns,
                        entity_counts=r.masked_entities,
                        latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                    )
                    return LiteLLMGuardrailResponse(
                        action="BLOCKED",
                        blocked_reason=r.rule_id or "BLOCKED",
                    )

                if r.masked_entities or (r.decision == "audit" and r.sanitized_text is not None):
                    intervened = True
                    intervened_rule = intervened_rule or r.rule_id
                    all_patterns.extend(r.matched_patterns)
                    for k, v in r.masked_entities.items():
                        merged_entities[k] = merged_entities.get(k, 0) + v
                    out_texts.append(r.sanitized_text if r.sanitized_text is not None else text)
                else:
                    out_texts.append(text)

            elapsed = round((time.perf_counter() - t0) * 1000, 3)
            log_decision(
                stage=stage,
                request_id=req_id,
                service_id="watchnyang",
                decision="audit" if intervened else "allow",
                rule_id=intervened_rule,
                http_status=200,
                matched_patterns=all_patterns,
                entity_counts=merged_entities,
                latency_ms=elapsed,
            )
            if intervened:
                return LiteLLMGuardrailResponse(action="GUARDRAIL_INTERVENED", texts=out_texts)
            return LiteLLMGuardrailResponse(action="NONE")

        # input_type == "response" -> Post-call Fail-Closed 검증
        for text in body.texts:
            r = _evaluate_post_call(
                PostCallRequest(request_id=req_id, service_id="watchnyang", text=text),
                emit_log=False,
            )
            if r.decision == "block":
                log_decision(
                    stage=stage,
                    request_id=req_id,
                    service_id="watchnyang",
                    decision="block",
                    rule_id=r.rule_id,
                    http_status=r.http_status,
                    matched_patterns=r.matched_patterns,
                    entity_counts=r.detected_entities,
                    latency_ms=round((time.perf_counter() - t0) * 1000, 3),
                )
                return LiteLLMGuardrailResponse(
                    action="BLOCKED",
                    blocked_reason=r.rule_id or "LLM-03",
                )

        log_decision(
            stage=stage,
            request_id=req_id,
            service_id="watchnyang",
            decision="allow",
            rule_id=None,
            http_status=200,
            matched_patterns=[],
            entity_counts={},
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
        return LiteLLMGuardrailResponse(action="NONE")
    except Exception:
        log_decision(
            stage=stage,
            request_id=req_id,
            service_id="watchnyang",
            decision="block",
            rule_id="LLM-03",
            http_status=503,
            matched_patterns=["GUARDRAIL_INTERNAL_ERROR"],
            entity_counts={},
            latency_ms=round((time.perf_counter() - t0) * 1000, 3),
        )
        return LiteLLMGuardrailResponse(action="BLOCKED", blocked_reason="GUARDRAIL_INTERNAL_ERROR")