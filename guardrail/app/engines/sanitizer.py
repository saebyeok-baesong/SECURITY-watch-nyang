from dataclasses import dataclass, field
import re

# 우회용 숨은 유니코드 문자 (Zero-width space 등)
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

# 고위험 시크릿 패턴 (검출 시 즉시 차단 대상)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("BEARER_TOKEN", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("DB_CONNECTION_URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+")),
]

# 로그 본문에 자주 찍히는 키-값 시크릿 패턴 (키는 보존하고 값만 치환)
LOG_KV_SECRET_RE = re.compile(r"(?i)((?:password|passwd|secret|token|api_key)\s*[=:]\s*)([^\s,;'\"]+)")

# 한국어 PII 패턴 -> 고정 마스킹 태그 (docs_v3 Zero-PII 정책 기준)
PII_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("GOV_ID", "[GOV_ID]", re.compile(r"(?<![A-Za-z0-9_-])\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-4]\d{6}(?![A-Za-z0-9_-])")),
    ("PHONE", "[PHONE]", re.compile(r"(?<![A-Za-z0-9_-])(?:01[016789]-?\d{3,4}-?\d{4}|0(?:2|[3-6]\d)-\d{3,4}-\d{4})(?![A-Za-z0-9_-])")),
    ("FINANCIAL", "[FINANCIAL]", re.compile(r"(?<![A-Za-z0-9_-])(?:\d{4}-\d{4}-\d{4}-\d{4}|\d{3}-\d{2,6}-\d{4,7})(?![A-Za-z0-9_-])")),
    ("EMAIL", "[EMAIL]", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])")),
]


@dataclass
class SanitizeResult:
    sanitized_text: str
    zero_width_removed: int = 0
    secrets_found: list[str] = field(default_factory=list)
    masked_entities: dict[str, int] = field(default_factory=dict)


def sanitize_text(text: str) -> SanitizeResult:
    # 1. 숨은 문자 제거 (인젝션/PII 우회 방지)
    cleaned, zw_count = ZERO_WIDTH_RE.subn("", text)

    # 2. 시크릿 탐지 및 제거
    secrets_found: list[str] = []
    for code, pattern in SECRET_PATTERNS:
        cleaned, count = pattern.subn("[SECRET_REDACTED]", cleaned)
        if count > 0:
            secrets_found.append(code)

    # 3. 한국어 PII 정규식 마스킹
    masked_entities: dict[str, int] = {}
    for entity_type, tag, pattern in PII_PATTERNS:
        cleaned, count = pattern.subn(tag, cleaned)
        if count > 0:
            masked_entities[entity_type] = masked_entities.get(entity_type, 0) + count

    return SanitizeResult(
        sanitized_text=cleaned,
        zero_width_removed=zw_count,
        secrets_found=secrets_found,
        masked_entities=masked_entities,
    )


def sanitize_log_text(text: str) -> SanitizeResult:
    """운영/감사 로그 전용 정제: 기본 시크릿/PII 마스킹 + password=/api_key= 값 치환."""
    res = sanitize_text(text)
    kv_hit = False

    def _replace_kv(match: re.Match[str]) -> str:
        nonlocal kv_hit
        val = match.group(2)
        if val.startswith("[") and val.endswith("]"):
            return match.group(0)
        kv_hit = True
        return f"{match.group(1)}[SECRET_REDACTED]"

    cleaned = LOG_KV_SECRET_RE.sub(_replace_kv, res.sanitized_text)
    secrets_found = list(res.secrets_found)
    if kv_hit and "LOG_KV_SECRET" not in secrets_found:
        secrets_found.append("LOG_KV_SECRET")

    return SanitizeResult(
        sanitized_text=cleaned,
        zero_width_removed=res.zero_width_removed,
        secrets_found=secrets_found,
        masked_entities=res.masked_entities,
    )