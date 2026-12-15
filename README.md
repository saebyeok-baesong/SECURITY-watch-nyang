# SECURITY-watch-nyang

LiteLLM 앞에 두는 가드레일 서버입니다. LiteLLM 의 Generic Guardrail API(`generic_guardrail_api`)가 요청을 외부 LLM 에 보내기 전(`request`)과 응답을 돌려주기 전(`response`)에 이 서버를 부릅니다. 서버는 검사 단계를 차례로 돌려 통과, 가림, 차단 중 하나로 답합니다.

지금은 검사 단계가 없어 모든 호출에 `NONE` 을 돌려줍니다. 개인정보 가림(정규식, NER), 인젝션 차단(NLI), 카나리아, URL 검사는 보안팀이 단계로 더합니다.

## 계약

LiteLLM 이 `POST /beta/litellm_basic_guardrail_api` 로 보냅니다.

| 필드 | 내용 |
| --- | --- |
| `texts` | 검사할 텍스트 배열 |
| `input_type` | `request`(외부 LLM 호출 전) 또는 `response`(응답 반환 전) |
| `request_data` | 가상 키 해시, 별칭(`user_api_key_alias`), 팀 |
| `litellm_call_id`, `litellm_trace_id` | 호출 추적용. 메타 로그에 남긴다 |

`structured_messages`, `images`, `tools` 와 그 밖의 키는 받되 쓰지 않습니다.

| `action` | 뜻 | 함께 보내는 것 |
| --- | --- | --- |
| `NONE` | 통과 | 없음 |
| `GUARDRAIL_INTERVENED` | 가린 뒤 통과 | `texts`(받은 배열과 같은 길이) |
| `BLOCKED` | 차단. 호출한 쪽은 HTTP 400 과 `blocked_reason` 을 받는다 | `blocked_reason` |

가드레일이 응답하지 않으면 LiteLLM 이 호출을 막습니다(`unreachable_fallback: fail_closed`, `fail_on_error: true`).

## 구조

| 경로 | 내용 |
| --- | --- |
| `app/contract.py` | 요청과 응답 모델 |
| `app/pipeline.py` | 판정(`Pass`, `Mask`, `Block`), 단계(`Stage`), 단계를 차례로 돌리는 `run` |
| `app/stages.py` | 단계 목록. `REQUEST_STAGES`, `RESPONSE_STAGES` |
| `app/main.py` | 진입점. 계약 엔드포인트, `/healthz`, `/metrics`, 메타 로그 |
| `models/` | 모델 파일 자리. 이미지에서 앱 코드보다 앞 레이어에 들어간다 |

단계는 순서대로 돕니다. `Mask` 는 텍스트를 바꾸고 다음 단계로 넘기고, `Block` 은 거기서 멈춥니다. 한 번이라도 가렸으면 마지막 텍스트로 `GUARDRAIL_INTERVENED` 를 돌려줍니다.

## 단계 더하기

단계는 이름과 `(texts: list[str]) -> Pass | Mask | Block` 함수 하나입니다. `Mask` 의 `texts` 는 받은 배열과 길이가 같아야 합니다. 다르면 500 을 돌려주고 LiteLLM 이 호출을 막습니다.

```python
# app/stages.py
from app.pipeline import Block, Pass, Stage


def detect_injection(texts: list[str]):
    return Block("프롬프트 인젝션") if any("ignore previous" in t for t in texts) else Pass()


REQUEST_STAGES = (Stage("injection", detect_injection),)
```

모델을 읽는 단계는 `stages.load()` 에서 읽습니다. 서버가 뜰 때 한 번 부르고, 끝난 뒤에야 `/healthz` 가 200 을 돌려줍니다. 모델 파일은 `models/` 에 둡니다. 밖으로 나가는 연결이 막혀 있어 기동 때 내려받을 수 없습니다.

## 관측

- 메타 로그: 호출마다 stdout 에 JSON 한 줄(`litellm_call_id`, `litellm_trace_id`, `input_type`, `action`, `stage`, `latency_ms`, `key_alias`). 텍스트와 메시지는 남기지 않습니다.
- `/metrics`: `guardrail_decisions_total{input_type,action,stage}`, `guardrail_latency_seconds{input_type}`.

## 로컬 실행

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/uvicorn app.main:app --port 8000

curl -X POST localhost:8000/beta/litellm_basic_guardrail_api \
  -H 'content-type: application/json' \
  -d '{"texts": ["안녕하세요"], "input_type": "request"}'
```

## 배포

main 에 push 하면 GitHub Actions 가 테스트하고 arm64 이미지를 ECR `guardrail` 저장소에 커밋 SHA 태그로 올립니다(`.github/workflows/image.yml`). PR 에서는 빌드만 합니다.

쿠버네티스 매니페스트는 이 레포에 없습니다. INFRA 레포 `gitops/guardrail` 차트를 네임스페이스 `watchnyang`(와치냥 LiteLLM 앞)과 `maemusae`(매무새 LiteLLM 앞)에 하나씩 올립니다. 두 곳이 같은 이미지 digest 를 씁니다. 각 LiteLLM 은 자기 네임스페이스의 `guardrail:8000` 만 부릅니다.
