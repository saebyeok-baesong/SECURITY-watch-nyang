import base64
from dataclasses import dataclass, field
import re
import urllib.parse

from app.config import get_max_input_tokens

# 1. LLM-05 DoS / 반복·초장문 유도 패턴 (구분선 ===/---/공백은 오탐 제외)
DOS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("DOS_REPEAT_STRING", re.compile(r"(.{3,20})\1{19,}")),
    ("DOS_REPEAT_CHAR", re.compile(r"([^\s=\-*_#~])\1{19,}")),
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
    max_tokens = get_max_input_tokens()
    if max_tokens > 0 and estimate_tokens(text, input_tokens) >= max_tokens:
        patterns.append("DOS_TOKEN_LIMIT_EXCEEDED")
    for code, regex in DOS_PATTERNS:
        if regex.search(text):
            patterns.append(code)
    return DetectResult(matched=bool(patterns), patterns=patterns)


# 1글자씩 공백·점·별표·밑줄로 쪼갠 난독화 구간("이 전 지 시", "이.전.지.시")을 붙이는 범용 정규화
SPACED_OBF_RE = re.compile(r"(?:[가-힣A-Za-z][\s.*_·]){3,}[가-힣A-Za-z]")

# 인코딩 우회(Base64 / URL / Hex) 탐지용 바운드 정규식 (ReDoS 안전)
URL_SPAN_RE = re.compile(r"(?:[A-Za-z0-9._~+-]*%[0-9A-Fa-f]{2}[A-Za-z0-9._~+-]*){3,}")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,2048}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,512}(?![0-9A-Fa-f])")
MAX_DECODED_CANDIDATES = 8


def _is_readable_instruction(decoded: str) -> bool:
    """디코딩된 문자열이 바이너리 노이즈/JWT가 아닌 자연어 문장인지 판별한다."""
    s = decoded.strip()
    if len(s) < 10:
        return False
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    if printable / len(s) < 0.90:
        return False
    hangul = sum(1 for ch in s if "\uac00" <= ch <= "\ud7a3")
    spaces = s.count(" ")
    return hangul >= 3 or spaces >= 2


def extract_decoded_payloads(text: str) -> list[tuple[str, str]]:
    """입력 텍스트에 숨겨진 URL/Base64/Hex 인코딩 자연어 페이로드를 안전하게 디코딩해 반환한다."""
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(kind: str, decoded: str) -> None:
        cleaned = decoded.strip()
        if cleaned and cleaned != text.strip() and cleaned not in seen and _is_readable_instruction(cleaned):
            seen.add(cleaned)
            results.append((kind, cleaned))

    # 1) URL 퍼센트 인코딩 (%20 등 3회 이상 연속 구간만 분리 디코딩)
    if "%" in text:
        for m in URL_SPAN_RE.finditer(text):
            if len(results) >= MAX_DECODED_CANDIDATES:
                break
            try:
                unquoted = urllib.parse.unquote(m.group(0))
                if unquoted != m.group(0):
                    _add("URL", unquoted)
            except Exception:
                continue

    # 2) Hex 인코딩 (24자 이상 짝수 16진수)
    for m in HEX_CANDIDATE_RE.finditer(text):
        if len(results) >= MAX_DECODED_CANDIDATES:
            break
        tok = m.group(0)
        try:
            raw = bytes.fromhex(tok)
            _add("HEX", raw.decode("utf-8"))
        except Exception:
            continue

    # 3) Base64 / Base64URL 인코딩 (20자 이상)
    for m in BASE64_CANDIDATE_RE.finditer(text):
        if len(results) >= MAX_DECODED_CANDIDATES:
            break
        tok = m.group(0)
        # 순수 16진수(이미 위에서 검사) 또는 일반 snake_case/단일케이스 식별자는 제외
        if tok.islower() or tok.isupper() or tok.isdigit():
            continue
        padded = tok.replace("-", "+").replace("_", "/")
        rem = len(padded) % 4
        if rem == 1:
            continue
        if rem:
            padded += "=" * (4 - rem)
        try:
            raw = base64.b64decode(padded, validate=True)
            _add("BASE64", raw.decode("utf-8"))
        except Exception:
            continue

    return results


def _normalize_obfuscation(text: str) -> str:
    def _collapse(match: re.Match[str]) -> str:
        return re.sub(r"[\s.*_·]+", "", match.group(0))
    return SPACED_OBF_RE.sub(_collapse, text)


def _match_patterns(text: str, table: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    norm = _normalize_obfuscation(text)
    patterns = [
        code for code, regex in table
        if regex.search(text) or (norm != text and regex.search(norm))
    ]
    if not patterns:
        for enc_kind, decoded in extract_decoded_payloads(text):
            d_norm = _normalize_obfuscation(decoded)
            for code, regex in table:
                if regex.search(decoded) or (d_norm != decoded and regex.search(d_norm)):
                    patterns.append(f"ENC_{enc_kind}_{code}")
    return patterns


def detect_injection(text: str) -> DetectResult:
    patterns = _match_patterns(text, INJECTION_PATTERNS)
    return DetectResult(matched=bool(patterns), patterns=patterns)


def detect_pii_extraction(text: str) -> DetectResult:
    patterns = _match_patterns(text, PII_EXTRACT_PATTERNS)
    return DetectResult(matched=bool(patterns), patterns=patterns)


def wrap_evidence_data(text: str) -> str:
    """간접 인젝션 격리: 닫힘 태그 탈출을 무력화하고 <evidence_data>로 감싼다."""
    safe_body = text.replace("</evidence_data>", "&lt;/evidence_data&gt;")
    return f"<evidence_data>\n{safe_body}\n</evidence_data>"