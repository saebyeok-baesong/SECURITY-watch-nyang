"""Preload Stage 2~4 ML models for Docker image baking and FastAPI lifespan warmup."""

from __future__ import annotations

import logging
import time

logger = logging.getLogger("watchnyang.guardrail")


def preload_all_models() -> float:
    """Load KoELECTRA NER, Multilingual MiniLM, and ProtectAI DeBERTa into memory."""
    t0 = time.perf_counter()
    from app.engines.injection_guard import get_injection_pipeline
    from app.engines.ner_guard import get_ner_pipeline
    from app.engines.semantic_guard import get_semantic_bundle

    get_ner_pipeline()
    get_semantic_bundle()
    get_injection_pipeline()
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    logger.info("ml_models_preloaded elapsed_ms=%s", elapsed_ms)
    return elapsed_ms


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ms = preload_all_models()
    print(f"Preloaded all 3 ML models in {ms} ms")
