from datetime import datetime, timezone
import json
import logging
import sys


def get_guardrail_logger() -> logging.Logger:
    logger = logging.getLogger("watchnyang.guardrail")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
    return logger


def log_decision(
    *,
    stage: str,
    request_id: str | None,
    service_id: str,
    decision: str,
    rule_id: str | None,
    http_status: int,
    matched_patterns: list[str],
    entity_counts: dict[str, int],
    latency_ms: float,
) -> None:
    """Zero-Content 로그: 원문 텍스트 필드는 구조적으로 받지 않는다 (Alloy/Loki 표준 필드 호환)."""
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    level = "WARN" if decision in ("block", "audit") else "INFO"
    record = {
        "time": now_iso,
        "timestamp": now_iso,
        "level": level,
        "logger": "watchnyang.guardrail",
        "message": f"guardrail_{stage}_{decision}",
        "stage": stage,
        "request_id": request_id or "-",
        "service_id": service_id,
        "decision": decision,
        "rule_id": rule_id,
        "http_status": http_status,
        "matched_patterns": matched_patterns,
        "entity_counts": entity_counts,
        "latency_ms": latency_ms,
    }
    get_guardrail_logger().info(json.dumps(record, ensure_ascii=False))