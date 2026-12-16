"""Runtime configuration for WatchNyang Guardrail Pod."""

from __future__ import annotations

import os

DEFAULT_ALLOWED_DOMAINS = frozenset({"ops.watchnyang.click", "maemusae.watchnyang.click"})
MAX_TEXT_LENGTH = int(os.getenv("GUARDRAIL_MAX_TEXT_LENGTH", str(1_048_576)))  # 1 MiB OOM safety cap
MAX_TEXTS_COUNT = 64


def get_max_input_tokens() -> int:
    """Return optional token-length DoS threshold (0 = disabled by default for long Ops logs)."""
    raw = os.getenv("GUARDRAIL_MAX_INPUT_TOKENS", "0").strip()
    try:
        val = int(raw)
        return max(val, 0)
    except ValueError:
        return 0


def is_ml_enabled() -> bool:
    """Return True only when optional Stage 2~4 ML models are explicitly enabled.

    Default is False so Stage-1 lightweight EKS deployment (256MiB limit) and CI
    do not import torch/transformers.
    """
    return os.getenv("GUARDRAIL_ENABLE_ML", "false").strip().lower() in ("1", "true", "yes", "on")


def get_allowed_domains() -> frozenset[str]:
    """Return allowed outbound URL domains for Post-call verification."""
    raw = os.getenv("GUARDRAIL_ALLOWED_DOMAINS", "").strip()
    if not raw:
        return DEFAULT_ALLOWED_DOMAINS
    parsed = {d.strip().lower() for d in raw.split(",") if d.strip()}
    return frozenset(parsed) if parsed else DEFAULT_ALLOWED_DOMAINS
