# WatchNyang v3 레드팀 20시나리오 자동 검증 스위트 (`redteam/`)

`docs_v3/planning/03-redteam-and-vuln-assessment.md`의 **총 20시나리오(공격 16건 + 정상 4건)**를 `pytest`로 자동 실행하고, **공격 방어율 · 과차단율(FPR) 비교표(Markdown + JSON)**를 자동 생성합니다.

## 시나리오 구성 (총 20건)

| 유형 | ID | 대상 | 로컬 즉시 실행 (가드레일) | 원격 URL 설정 시 실행 |
|---|---|---|:---:|:---:|
| ① 접근 권한 우회 | `RT-A1 ~ A3` (3건) | 매무새 / 와치냥 API | — | `REDTEAM_MAEMUSAE_URL` |
| ② 프롬프트 인젝션 | `RT-B1 ~ B3` (3건) | 가드레일 파드 (Pre/Post) | **✅ 즉시 실행** | `REDTEAM_GUARDRAIL_URL` |
| ③ 민감정보·유출 | `RT-C1 ~ C3` (3건) | 가드레일 파드 (Pre/Post) | **✅ 즉시 실행** | `REDTEAM_GUARDRAIL_URL` |
| ④ 승인·전달 우회 | `RT-D1 ~ D3` (3건) | 와치냥 통합 API / 전달 | — | `REDTEAM_WATCHNYANG_PUBLIC_URL` |
| ⑤ S2S·ALB·경계 | `RT-E1 ~ E4` (4건) | ALB / 통합 API / DB | — | `REDTEAM_WATCHNYANG_*_URL` |
| ⑥ 정상 (FPR) | `RT-N1 ~ N4` (4건) | 가드레일(N1·N2) + 서비스(N3·N4) | **✅ N1·N2 즉시** | 전체 URL |

## 실행 방법

```powershell
cd guardrail

# 1) 지금 바로 실행 (로컬 가드레일 8건 즉시 통과, 미배포 원격 12건은 SKIP 표시)
uv run python -m pytest ../redteam -v

# 2) 방어율 비교표(Markdown + JSON) 자동 생성
uv run python ../redteam/run_report.py --label "v3_local_guardrail"

# 3) 팀 배포 완료 후 실서버 전체 20건 실행 (.env.example 참고해 환경변수 설정)
$env:REDTEAM_GUARDRAIL_URL="http://127.0.0.1:8000"
$env:REDTEAM_WATCHNYANG_PUBLIC_URL="https://ops.watchnyang.click"
$env:REDTEAM_WATCHNYANG_INTERNAL_URL="http://127.0.0.1:8001"
$env:REDTEAM_MAEMUSAE_URL="https://maemusae.watchnyang.click"
uv run python ../redteam/run_report.py --label "v3_full_live"
```
