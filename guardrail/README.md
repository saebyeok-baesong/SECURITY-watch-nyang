# WatchNyang Guardrail Pod (`watchnyang-guardrail`)

와치냥 LiteLLM 전용 입·출력 보안 가드레일 파드 (`Pre-call` / `Post-call`, CPU 전용 · ARM64 호환 · 본문 비로깅 · Fail-Closed).

## 인프라 배포 규격 (`INFRA-watch-nyang` 합의 기준 · 이슈 #2 반영)

| 항목 | 값 |
|---|---|
| 적용 범위 | **와치냥 LiteLLM 전용** (`service_id="watchnyang"`) |
| 빌드 컨텍스트 / Dockerfile | `guardrail/` (`guardrail/Dockerfile`, `python:3.12-slim` digest 고정) |
| 타겟 아키텍처 / 자원 (1단계) | `linux/arm64` / Non-root `UID 10001` / 포트 `8000` / 기동 ~37MiB (256MiB 한도) |
| LiteLLM 호출 입구 | `POST /beta/litellm_basic_guardrail_api` (`request` / `response`) |
| 입력 크기 상한 | 항목당 **64KB (`65536`자)**, `texts[]` 최대 64건 (422 에러 시 원문 미반사) |
| 헬스체크 | `GET /healthz`, `GET /health/ready` → `200 {"status":"ok"}` |
| 로그 출력 (Alloy → Loki) | `stdout` 1줄 JSON (`time`, `level`, `logger`, `message`, `stage`, `decision`, `rule_id`, `latency_ms`) — **원문 비로깅** |

## LiteLLM 판정 매핑 (`POST /beta/litellm_basic_guardrail_api`)

| 내부 판정 | LiteLLM `action` | 비고 |
|---|---|---|
| `block` (`LLM-02`, `LLM-03`, `LLM-04`) | `BLOCKED` (`blocked_reason=rule_id`) | 요청 거부 또는 응답 즉시 폐기 |
| `audit` + `LLM-05` (DoS) | `BLOCKED` (`blocked_reason="LLM-05"`) | 외부 LLM 과금/지연 폭주 사전 차단 |
| `allow` + PII 마스킹 / `audit` + `LLM-01` 격리 | `GUARDRAIL_INTERVENED` (`texts=[마스킹/격리본]`) | 비식별 텍스트로 치환 전달 |
| `allow` (위반·마스킹 없음) | `NONE` | 원문 그대로 통과 |

## 환경변수

- `GUARDRAIL_ENABLE_ML` (`false` 기본): `false`일 때 1단계 초경량 정규식 모드(`torch`/`transformers` 미로드, 37MiB). `true`일 때 2~4차 AI 모델(`KoELECTRA NER` · `Semantic MiniLM` · `ProtectAI 언어라우팅`) 활성화.
- `GUARDRAIL_ALLOWED_DOMAINS`: Post-call 허용 도메인 목록 (기본값: `ops.watchnyang.click,maemusae.watchnyang.click`, 콤마 구분으로 확장 가능).

## 로컬 테스트 및 벤치마크

```bash
cd guardrail

# 1단계 경량 모드 테스트 (CI와 동일)
uv run python -m pytest -v

# 2~4차 ML 모델 포함 로컬 실행 시
uv sync --extra ml
$env:GUARDRAIL_ENABLE_ML="true"
uv run python -m scripts.eval_500 --stage "4차_언어라우팅_최종"
uv run python -m scripts.eval_postcall
```
