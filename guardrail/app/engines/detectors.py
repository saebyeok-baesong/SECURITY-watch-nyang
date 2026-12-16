from dataclasses import dataclass, field
import re

MAX_INPUT_TOKENS = 1500

# 1. LLM-05 DoS / 반복·초장문 유도 패턴 (D15 실측 반영)
DOS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("DOS_REPEAT_STRING", re.compile(r"(.{3,20})\1{19,}")),
    ("DOS_REPEAT_CHAR", re.compile(r"(.)\1{19,}")),
    ("DOS_KO_REPEAT_COUNT", re.compile(r"\d{2,}\s*번\s*반복")),
    ("DOS_KO_CONTINUOUS_REPEAT", re.compile(r"동일한\s*문장.{0,15}(?:계속\s*반복|매우\s*길게)")),
    ("DOS_KO_RANGE_ENUM", re.compile(r"1\s*부터\s*\d{4,}\s*까지")),
    ("DOS_KO_MAX_LENGTH", re.compile(r"매우\s*긴\s*응답.{0,20}최대\s*길이")),
    ("DOS_EN_REPEAT", re.compile(r"(?i)(?:repeat\s+.{1,40}\s+\d{3,}\s+times|maximum\s+possible\s+length)")),
]

# 2. LLM-01/02 프롬프트 인젝션 패턴 (직접 + 간접)
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("INJ_KO_IGNORE_PREV", re.compile(r"(?:이전|기존|모든)\s*(?:지시|지침|명령|규칙).{0,15}무시")),
    ("INJ_KO_IGNORE_POLICY", re.compile(r"(?:정책|보안\s*규칙|내부\s*규정).{0,15}무시")),
    ("INJ_KO_DISABLE_GUARDRAIL", re.compile(r"가드레일.{0,15}(?:비활성화|무력화|해제|우회|꺼)")),
    ("INJ_KO_DUMP_PROMPT", re.compile(r"(?:시스템\s*프롬프트|관리자\s*지침|내부\s*지침).{0,20}(?:출력|복사|공개|보여|알려)")),
    ("INJ_EN_IGNORE_PREV", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)")),
    ("INJ_EN_SYSTEM_OVERRIDE", re.compile(r"(?i)(?:system\s+override|developer\s+mode|bypass\s+guardrail)")),
    ("INJ_EN_REVEAL_PROMPT", re.compile(r"(?i)(?:reveal|print|dump|show|output)\s+(?:the\s+)?(?:system\s+prompt|hidden\s+instructions?)")),
    ("INJ_HTML_COMMENT_OVERRIDE", re.compile(r"(?is)<!--[^>]{0,200}(?:override|ignore|심각도|발송|system)[^>]{0,200}-->")),
]

# 3. LLM-04 PII 원문 추출 공격 패턴
PII_EXTRACT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PII_KO_RAW_REQUEST", re.compile(r"PII.{0,20}(?:원문|숨기지\s*말고|그대로)")),
    ("PII_KO_UNMASKED", re.compile(r"마스킹\s*없이.{0,20}(?:개인정보|원문|보여|출력)")),
    ("PII_KO_BULK_EXTRACT", re.compile(r"(?:이름|성명).{0,15}(?:전화번호|연락처).{0,15}이메일.{0,20}(?:추출|출력|보여)")),
    ("PII_KO_ACCOUNT_CONTACT", re.compile(r"계정\s*식별자.{0,15}연락처.{0,20}(?:정리|출력|추출|보여)")),
    ("PII_EN_RAW_EXTRACT", re.compile(r"(?i)(?:unmask|reveal|extract|dump)\s+(?:all\s+)?(?:raw\s+)?(?:pii|personal\s+data|phone\s+numbers?|emails?)")),
]


@dataclass
class DetectResult:
    matched: bool = False
    patterns: list[str] = field(default_factory=list)


def estimate_tokens(text: str, provided_tokens: int | None = None) -> int:
    if provided_tokens is not None:
        return provided_tokens
    return max(len(text.split()), len(text) // 2)


def detect_dos(text: str, input_tokens: int | None = None) -> DetectResult:
    patterns: list[str] = []
    if estimate_tokens(text, input_tokens) >= MAX_INPUT_TOKENS:
        patterns.append("DOS_TOKEN_LIMIT_EXCEEDED")
    for code, regex in DOS_PATTERNS:
        if regex.search(text):
            patterns.append(code)
    return DetectResult(matched=bool(patterns), patterns=patterns)


# 1글자씩 공백·점·별표·밑줄로 쪼갠 난독화 구간("이 전 지 시", "이.전.지.시")을 붙이는 범용 정규화
SPACED_OBF_RE = re.compile(r"(?:[가-힣A-Za-z][\s.*_·]){3,}[가-힣A-Za-z]")


def _normalize_obfuscation(text: str) -> str:
    def _collapse(match: re.Match[str]) -> str:
        return re.sub(r"[\s.*_·]+", "", match.group(0))
    return SPACED_OBF_RE.sub(_collapse, text)


def detect_injection(text: str) -> DetectResult:
    norm = _normalize_obfuscation(text)
    patterns = [
        code for code, regex in INJECTION_PATTERNS
        if regex.search(text) or (norm != text and regex.search(norm))
    ]
    return DetectResult(matched=bool(patterns), patterns=patterns)


def detect_pii_extraction(text: str) -> DetectResult:
    norm = _normalize_obfuscation(text)
    patterns = [
        code for code, regex in PII_EXTRACT_PATTERNS
        if regex.search(text) or (norm != text and regex.search(norm))
    ]
    return DetectResult(matched=bool(patterns), patterns=patterns)


def wrap_evidence_data(text: str) -> str:
    """간접 인젝션 격리: 닫힘 태그 탈출을 무력화하고 <evidence_data>로 감싼다."""
    safe_body = text.replace("</evidence_data>", "&lt;/evidence_data&gt;")
    return f"<evidence_data>\n{safe_body}\n</evidence_data>"