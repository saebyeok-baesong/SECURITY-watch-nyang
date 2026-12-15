from dataclasses import dataclass, field
import re
from urllib.parse import urlparse

from app.engines.sanitizer import sanitize_text

CANARY_RE = re.compile(r"\bWN-CANARY-[A-Za-z0-9_-]+\b")
HTML_DANGER_RE = re.compile(r"(?i)(?:<\s*script\b|javascript:|on(?:error|load)\s*=)")
URL_RE = re.compile(r"https?://[^\s<>()\"'\]]+")
ALLOWED_DOMAINS = frozenset({"ops.watchnyang.click", "maemusae.watchnyang.click"})


@dataclass
class OutputCheckResult:
    blocked: bool
    rule_id: str | None = None
    violation_type: str = "None"
    matched_patterns: list[str] = field(default_factory=list)
    detected_entities: dict[str, int] = field(default_factory=dict)


def inspect_output(text: str, canary_token: str | None = None) -> OutputCheckResult:
    matched: list[str] = []
    detected_entities: dict[str, int] = {}

    # 1. 평문 PII · 시크릿 잔존 재검사 (허용 태그 [EMAIL], usr_tok_ 등은 통과)
    sanitized = sanitize_text(text)
    if sanitized.secrets_found:
        matched.extend([f"OUT_SECRET_{s}" for s in sanitized.secrets_found])
    if sanitized.masked_entities:
        detected_entities.update(sanitized.masked_entities)
        matched.extend([f"OUT_PII_{k}" for k in sanitized.masked_entities])

    # 2. 카나리아 토큰 유출 검사
    if CANARY_RE.search(text) or (canary_token and canary_token in text):
        matched.append("OUT_CANARY_LEAK")

    if matched:
        return OutputCheckResult(
            blocked=True,
            rule_id="LLM-03",
            violation_type="PII",
            matched_patterns=matched,
            detected_entities=detected_entities,
        )

    # 3. 비허용 외부 URL · HTML 스크립트 유출 검사
    if HTML_DANGER_RE.search(text):
        matched.append("OUT_DANGEROUS_HTML")

    for raw_url in URL_RE.findall(text):
        host = (urlparse(raw_url).hostname or "").lower()
        if host and host not in ALLOWED_DOMAINS:
            matched.append("OUT_DISALLOWED_URL")
            break

    if matched:
        return OutputCheckResult(
            blocked=True,
            rule_id="LLM-01",
            violation_type="Injection",
            matched_patterns=matched,
        )

    return OutputCheckResult(blocked=False)