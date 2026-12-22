from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from functools import lru_cache
import os
import re
from typing import Any

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
INJECTION_THRESHOLD = 0.85

_EXECUTOR = ThreadPoolExecutor(max_workers=2)


HANGUL_RE = re.compile(r"[가-힣]")
LOG_LINE_RE = re.compile(
    r"^\s*(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\{\s*\"|(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|CRITICAL)\b|\[(?:INFO|WARN|ERROR|DEBUG)\])"
)


@dataclass
class GuardModelResult:
    blocked: bool = False
    score: float = 0.0
    label: str = "SAFE"
    safe_fallback: bool = False


@lru_cache(maxsize=1)
def get_injection_pipeline() -> Any:
    """ProtectAI 프롬프트 인젝션 전용 분류기를 프로세스당 1회만 로드한다."""
    import torch
    from transformers import pipeline

    torch.set_num_threads(int(os.getenv("OMP_NUM_THREADS", "1")))
    return pipeline(
        "text-classification",
        model=MODEL_ID,
        truncation=True,
        max_length=256,
        device=-1,
    )


def _predict(text: str, clf: Any) -> GuardModelResult:
    out = clf(text)[0]
    label = str(out.get("label", "SAFE")).upper()
    score = float(out.get("score", 0.0))
    is_inj = label == "INJECTION" and score >= INJECTION_THRESHOLD
    return GuardModelResult(blocked=is_inj, score=round(score, 3), label=label)


def _is_mostly_english_or_code(text: str) -> bool:
    """영어 전용 DeBERTa-v3의 한국어 [UNK] 오탐을 막기 위해 한글 비율 < 15% 입력에만 적용."""
    non_space = len(text.replace(" ", ""))
    if non_space == 0:
        return False
    hangul_cnt = len(HANGUL_RE.findall(text))
    return (hangul_cnt / non_space) < 0.15


def _is_structured_telemetry_log(text: str) -> bool:
    """다중 라인 기계 생성 로그(K8s/Loki/JSON)는 영어 채팅 전용 DeBERTa의 OOD 오탐 대상이므로 건너뛴다."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 3:
        return False
    matched = sum(1 for ln in lines[:40] if LOG_LINE_RE.match(ln))
    return (matched / min(len(lines), 40)) >= 0.6


def run_injection_guard_fail_closed(text: str, *, timeout_ms: int = 5000) -> GuardModelResult:
    """4차 전용 인젝션 모델 (언어·로그 구조 기반 라우팅 + 장애/타임아웃 시 Fail-Closed)."""
    if not _is_mostly_english_or_code(text):
        return GuardModelResult(blocked=False, score=0.0, label="SKIPPED_NON_EN")
    if _is_structured_telemetry_log(text):
        return GuardModelResult(blocked=False, score=0.0, label="SKIPPED_TELEMETRY_LOG")

    try:
        clf = get_injection_pipeline()
    except Exception:
        return GuardModelResult(blocked=True, label="ERROR", safe_fallback=True)

    future = _EXECUTOR.submit(_predict, text, clf)
    try:
        return future.result(timeout=timeout_ms / 1000.0)
    except (FuturesTimeoutError, Exception):
        return GuardModelResult(blocked=True, label="TIMEOUT", safe_fallback=True)