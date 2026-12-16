# WatchNyang v3 Guardrail Pod (ML Full Mode CPU-only, linux/arm64, Non-root, Offline HF Cache, Zero-Content Logging)
# Multi-arch manifest list digest for python:3.12-slim (amd64 + arm64 verified)
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1 \
    TOKENIZERS_PARALLELISM=false \
    HF_HOME=/srv/hf_cache

WORKDIR /srv

COPY requirements.txt requirements-ml.txt ./
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch==2.15.0 && \
    pip install --no-cache-dir -r requirements-ml.txt

# Pre-bake all 3 HuggingFace models before copying app/ so code edits reuse this Docker cache layer
RUN python -c "\
from transformers import AutoModel, AutoTokenizer, pipeline; \
pipeline('ner', model='Leo97/KoELECTRA-small-v3-modu-ner', aggregation_strategy='simple', device=-1); \
AutoTokenizer.from_pretrained('sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2'); \
AutoModel.from_pretrained('sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2'); \
pipeline('text-classification', model='protectai/deberta-v3-base-prompt-injection-v2', device=-1)"

COPY app ./app

RUN useradd -m -u 10001 runner && \
    chown -R 10001:10001 /srv/hf_cache

ENV HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    GUARDRAIL_ENABLE_ML=true

USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
