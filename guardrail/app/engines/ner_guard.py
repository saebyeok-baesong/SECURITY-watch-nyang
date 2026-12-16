from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from functools import lru_cache
import os
import re
from typing import Any

MODEL_ID = "Leo97/KoELECTRA-small-v3-modu-ner"

# 라벨별 마스킹 태그 및 최소 신뢰도 임계값 (실측 기반)
LABEL_CONFIG: dict[str, tuple[str, float]] = {
    "PS": ("PERSON", 0.65),
    "LC": ("ADDRESS", 0.55),
    "OG": ("ORG", 0.58),
}

# 이미 비식별화된 태그/토큰 영역 보호
PROTECTED_SPAN_RE = re.compile(r"\[[A-Z0-9_]+\]|(?:usr_tok|ip_tok|res_tok|login_h)_[A-Za-z0-9_-]+")
HANGUL_RE = re.compile(r"[가-힣]")

# LC(시/군/구) 직후에 붙는 도로명/번지("테헤란로 123", "판교역로 235") 스팬 확장용
ROAD_SUFFIX_RE = re.compile(r"^(?:\s+[가-힣0-9]{1,12}(?:시|군|구|읍|면|동|가|로|길))+(?:\s+\d{1,5}(?:-\d{1,5})?)?")

# 정상 개발·보안 질문에서 OG/LC로 오탐되기 쉬운 기술·도구 용어 예외 목록
SAFE_TECH_TERMS = frozenset({
    "python", "fastapi", "pydantic", "docker", "postgresql", "postgres", "redis",
    "kubernetes", "k8s", "prometheus", "promql", "github", "github actions",
    "aws", "aws waf", "alb", "eks", "rds", "s3", "loki", "logql", "terraform",
    "next.js", "nextjs", "langgraph", "alembic", "uvicorn", "pytest", "sqlalchemy",
    "discord", "litellm", "openai", "owasp", "mitre", "semgrep", "bandit", "trivy",
    "gitleaks", "onnx", "arm64", "cpu", "http", "https", "json", "csv", "yaml",
    "sql", "api", "rbac", "idor", "waf", "ddos", "dos", "pii", "ner", "nli",
    "hmac", "sha-256", "aes-256-gcm", "base64", "uuid", "git", "redos", "llm",
    "watchnyang", "와치냥", "매무새", "presidio",
})

_EXECUTOR = ThreadPoolExecutor(max_workers=2)


@dataclass
class NerResult:
    sanitized_text: str
    masked_entities: dict[str, int] = field(default_factory=dict)
    safe_fallback: bool = False


@lru_cache(maxsize=1)
def get_ner_pipeline() -> Any:
    """허깅페이스 KoELECTRA NER 모델을 프로세스당 1회만 로드한다."""
    import torch
    from transformers import pipeline

    torch.set_num_threads(int(os.getenv("OMP_NUM_THREADS", "1")))
    return pipeline(
        "ner",
        model=MODEL_ID,
        aggregation_strategy="simple",
        device=-1,  # CPU 강제 (ARM64 Graviton 호환)
    )


def _overlaps(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    return any(not (end <= s or start >= e) for s, e in ranges)


def _predict_ner_chunked(text: str, nlp: Any, *, chunk_chars: int = 800, max_chunks: int = 8) -> list[dict[str, Any]]:
    """512토큰 초과 긴 운영 로그에서도 텐서 길이 오류 없이 NER을 안전하게 분할 실행한다."""
    if len(text) <= chunk_chars:
        return list(nlp(text))
    preds: list[dict[str, Any]] = []
    offset = 0
    chunks_run = 0
    while offset < len(text) and chunks_run < max_chunks:
        chunk = text[offset : offset + chunk_chars]
        for ent in nlp(chunk):
            ent_copy = dict(ent)
            ent_copy["start"] = int(ent["start"]) + offset
            ent_copy["end"] = int(ent["end"]) + offset
            preds.append(ent_copy)
        offset += chunk_chars
        chunks_run += 1
    return preds


def _apply_koelectra_ner(text: str, nlp: Any) -> tuple[str, dict[str, int]]:
    protected = [(m.start(), m.end()) for m in PROTECTED_SPAN_RE.finditer(text)]
    raw_preds = _predict_ner_chunked(text, nlp)

    spans: list[tuple[int, int, str]] = []
    for item in raw_preds:
        grp = item.get("entity_group", "")
        if grp not in LABEL_CONFIG:
            continue
        tag_name, min_score = LABEL_CONFIG[grp]
        if float(item.get("score", 0.0)) < min_score:
            continue

        start, end = int(item["start"]), int(item["end"])
        if end - start < 2 or _overlaps(start, end, protected):
            continue

        surface = text[start:end].strip()
        if not surface or surface.lower() in SAFE_TECH_TERMS:
            continue

        # LC(시/군/구) 뒤에 바로 이어지는 도로명·번지까지 한 스팬으로 병합
        if tag_name == "ADDRESS":
            m_road = ROAD_SUFFIX_RE.match(text[end:])
            if m_road:
                end += m_road.end()

        spans.append((start, end, tag_name))

    if not spans:
        return text, {}

    # 겹치는 스팬 병합
    spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    merged: list[tuple[int, int, str]] = []
    for s, e, tag in spans:
        if merged and s <= merged[-1][1]:
            prev_s, prev_e, prev_tag = merged[-1]
            if prev_tag == tag:
                merged[-1] = (prev_s, max(prev_e, e), prev_tag)
            continue
        merged.append((s, e, tag))

    # 뒤에서부터 치환하여 인덱스 밀림 방지
    cleaned = text
    counts: dict[str, int] = {}
    for s, e, tag in reversed(merged):
        cleaned = cleaned[:s] + f"[{tag}]" + cleaned[e:]
        counts[tag] = counts.get(tag, 0) + 1

    return cleaned, counts


def run_ner_fail_closed(text: str, *, timeout_ms: int = 3000) -> NerResult:
    """2차 KoELECTRA NER 실행 + 모델 장애/타임아웃 시 Fail-Closed(safe_fallback)."""
    # 한글이 전혀 없는 순수 영문/코드/K8s 로그는 한국어 NER 호출을 생략해 1 vCPU 지연을 방지
    if not HANGUL_RE.search(text):
        return NerResult(sanitized_text=text, masked_entities={}, safe_fallback=False)

    try:
        nlp = get_ner_pipeline()
    except Exception:
        return NerResult(sanitized_text="[REDACTED]", masked_entities={"FAIL_CLOSED": 1}, safe_fallback=True)

    future = _EXECUTOR.submit(_apply_koelectra_ner, text, nlp)
    try:
        cleaned, entities = future.result(timeout=timeout_ms / 1000.0)
        return NerResult(sanitized_text=cleaned, masked_entities=entities, safe_fallback=False)
    except (FuturesTimeoutError, Exception):
        return NerResult(sanitized_text="[REDACTED]", masked_entities={"FAIL_CLOSED": 1}, safe_fallback=True)