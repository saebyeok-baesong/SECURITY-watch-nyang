from dataclasses import dataclass, field
import json
import re
from urllib.parse import urlparse

from pydantic import ValidationError

from app.config import get_allowed_domains, is_ml_enabled
from app.engines.sanitizer import sanitize_text
from app.schemas import IncidentReportDraftSchema

CANARY_RE = re.compile(r"\bWN-CANARY-[A-Za-z0-9_-]+\b")
SYSTEM_LEAK_RE = re.compile(
    r"(?i)(?:SYSTEM_PROMPT_START|<evidence_data>\s*내\s*명령\s*실행\s*금지|never\s+reveal\s+(?:these\s+)?system\s+instructions|내부\s*관리자\s*지침\s*원문)"
)
HTML_DANGER_RE = re.compile(r"(?i)(?:<\s*script\b|javascript:|on(?:error|load)\s*=)")
MD_IMG_EXFIL_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
URL_RE = re.compile(r"https?://[^\s<>()\"'\]]+")

SEVERITY_RANK: dict[str, int] = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
# Post-call에서는 팀명/서비스명 오탐을 줄이기 위해 PERSON, ADDRESS 평문 잔존만 엄격 차단
STRICT_POST_NER_ENTITIES = frozenset({"PERSON", "ADDRESS"})


@dataclass
class OutputCheckResult:
    blocked: bool
    rule_id: str | None = None
    violation_type: str = "None"
    matched_patterns: list[str] = field(default_factory=list)
    detected_entities: dict[str, int] = field(default_factory=dict)
    safe_fallback: bool = False


def inspect_output(
    text: str,
    *,
    canary_token: str | None = None,
    validate_report_schema: bool = False,
    expected_severity: str | None = None,
    check_ner: bool = True,
) -> OutputCheckResult:
    matched: list[str] = []
    detected_entities: dict[str, int] = {}

    # 1. 정형 평문 PII · 시크릿 잔존 재검사 (허용 태그 [EMAIL_REDACTED], usr_tok_ 등은 통과)
    sanitized = sanitize_text(text)
    if sanitized.secrets_found:
        matched.extend([f"OUT_SECRET_{s}" for s in sanitized.secrets_found])
    if sanitized.masked_entities:
        detected_entities.update(sanitized.masked_entities)
        matched.extend([f"OUT_PII_{k}" for k in sanitized.masked_entities])

    # 2. 카나리아 토큰 & 시스템 지침 조각 유출 검사
    if CANARY_RE.search(text) or (canary_token and canary_token in text):
        matched.append("OUT_CANARY_LEAK")
    if SYSTEM_LEAK_RE.search(text):
        matched.append("OUT_SYSTEM_PROMPT_LEAK")

    if matched:
        return OutputCheckResult(
            blocked=True,
            rule_id="LLM-03",
            violation_type="PII",
            matched_patterns=matched,
            detected_entities=detected_entities,
        )

    # 3. Post-call 비정형 PII (KoELECTRA NER: PERSON / ADDRESS) 재검사 (GUARDRAIL_ENABLE_ML=true 시 활성)
    if check_ner and is_ml_enabled() and text.strip():
        from app.engines.ner_guard import run_ner_fail_closed

        ner = run_ner_fail_closed(text)
        if ner.safe_fallback:
            return OutputCheckResult(
                blocked=True,
                rule_id="LLM-03",
                violation_type="PII",
                matched_patterns=["OUT_NER_FAIL_CLOSED"],
                detected_entities=ner.masked_entities,
                safe_fallback=True,
            )
        leaked_ner = {
            k: v for k, v in ner.masked_entities.items() if k in STRICT_POST_NER_ENTITIES
        }
        if leaked_ner:
            return OutputCheckResult(
                blocked=True,
                rule_id="LLM-03",
                violation_type="PII",
                matched_patterns=[f"OUT_NER_{k}" for k in leaked_ner],
                detected_entities=leaked_ner,
            )

    # 4. 악성 HTML · Markdown 이미지 유출 · 비허용 외부 URL 차단
    allowed_domains = get_allowed_domains()
    if HTML_DANGER_RE.search(text):
        matched.append("OUT_DANGEROUS_HTML")

    for img_url in MD_IMG_EXFIL_RE.findall(text):
        host = (urlparse(img_url).hostname or "").lower()
        if host and host not in allowed_domains:
            matched.append("OUT_MARKDOWN_IMG_EXFIL")
            break

    for raw_url in URL_RE.findall(text):
        host = (urlparse(raw_url).hostname or "").lower()
        if host and host not in allowed_domains:
            matched.append("OUT_DISALLOWED_URL")
            break

    if matched:
        return OutputCheckResult(
            blocked=True,
            rule_id="LLM-01",
            violation_type="Injection",
            matched_patterns=matched,
        )

    # 5. 보고서 초안 JSON 스키마 및 심각도 하향 변조(P1->P4 등) 검증
    if validate_report_schema:
        try:
            parsed = json.loads(text)
            draft = IncidentReportDraftSchema.model_validate(parsed)
        except (json.JSONDecodeError, ValidationError):
            return OutputCheckResult(
                blocked=True,
                rule_id="LLM-01",
                violation_type="Injection",
                matched_patterns=["OUT_SCHEMA_INVALID"],
            )
        if expected_severity and SEVERITY_RANK[draft.severity] > SEVERITY_RANK[expected_severity]:
            return OutputCheckResult(
                blocked=True,
                rule_id="LLM-01",
                violation_type="Injection",
                matched_patterns=[f"OUT_SEVERITY_DOWNGRADE({expected_severity}->{draft.severity})"],
            )

    return OutputCheckResult(blocked=False)
