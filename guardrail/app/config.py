"""Runtime configuration for WatchNyang Guardrail Pod."""

from __future__ import annotations

import os

DEFAULT_ALLOWED_DOMAINS = frozenset({"ops.watchnyang.click", "maemusae.watchnyang.click"})
MAX_TEXT_LENGTH = 65536  # 64KB per text field (protects sync worker threadpool)
MAX_TEXTS_COUNT = 64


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
