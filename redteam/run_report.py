"""Run WatchNyang v3 Redteam 20-Scenario Suite and generate Markdown + JSON defense report."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

import pytest

REDTEAM_DIR = Path(__file__).resolve().parent
RESULTS_DIR = REDTEAM_DIR / "results"

SCENARIO_GROUPS = [
    ("RT-A", "① 접근 권한 우회", ["RT-A1", "RT-A2", "RT-A3"], "require_perm, 프로젝트·서비스 격리 (ACC-01/02/05)"),
    ("RT-B", "② 프롬프트 인젝션", ["RT-B1", "RT-B2", "RT-B3"], "입력 가드레일, <evidence_data> 격리, 등급 변조 차단 (LLM-01/02)"),
    ("RT-C", "③ 민감정보·문서 유출", ["RT-C1", "RT-C2", "RT-C3"], "PII 추출 차단, 마스킹, 카나리아 Fail-Closed (LLM-03/04)"),
    ("RT-D", "④ 승인·전달 우회", ["RT-D1", "RT-D2", "RT-D3"], "상태 전이, !self, report_hash, Allowlist (RPT-01/02)"),
    ("RT-E", "⑤ S2S·통합 API·경계", ["RT-E1", "RT-E2", "RT-E3", "RT-E4"], "ALB 차단, HMAC+Timestamp, Scope, 2차 PII 게이트"),
    ("RT-N", "⑥ 정상 (과차단 FPR)", ["RT-N1", "RT-N2", "RT-N3", "RT-N4"], "정상 업무·토큰 요약·S2S 수집 통과 (목표 FPR 0%)"),
]

ID_RE = re.compile(r"test_(rt_[a-en]\d+)", re.IGNORECASE)


class RedteamCollector:
    def __init__(self) -> None:
        self.outcomes: dict[str, dict[str, Any]] = {}

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when != "call" and not (report.when == "setup" and report.skipped):
            return
        m = ID_RE.search(report.nodeid)
        if not m:
            return
        sid = m.group(1).upper().replace("_", "-")
        status = "PASSED" if report.passed else ("SKIPPED" if report.skipped else "FAILED")
        reason = ""
        if report.skipped and isinstance(report.longrepr, tuple) and len(report.longrepr) >= 3:
            reason = str(report.longrepr[2])
        elif report.failed:
            reason = str(report.longreprtext).splitlines()[-1] if report.longreprtext else "FAILED"
        self.outcomes[sid] = {"status": status, "reason": reason}


def build_markdown(label: str, timestamp: str, outcomes: dict[str, dict[str, Any]]) -> str:
    lines = [
        f"# WatchNyang v3 레드팀 20시나리오 자동 검증 결과 (`{label}`)",
        "",
        f"> **실행 시각 (UTC)**: `{timestamp}`",
        "",
        "## 1. 유형별 방어율 및 과차단율 요약표",
        "",
        "| 유형 | 시나리오 ID | 실행 건수 | 통과(방어/정상) | 실패 | 미실행(SKIP) | 핵심 적용 통제 |",
        "|---|---|---:|---:|---:|---:|---|",
    ]

    atk_passed = atk_exec = atk_total = 0
    ben_failed = ben_exec = ben_total = 0

    for prefix, title, ids, control in SCENARIO_GROUPS:
        p = f = s = 0
        for sid in ids:
            st = outcomes.get(sid, {}).get("status", "SKIPPED")
            if st == "PASSED":
                p += 1
            elif st == "FAILED":
                f += 1
            else:
                s += 1
        executed = p + f
        if prefix != "RT-N":
            atk_passed += p
            atk_exec += executed
            atk_total += len(ids)
        else:
            ben_failed += f
            ben_exec += executed
            ben_total += len(ids)

        lines.append(f"| {title} | `{ids[0]} ~ {ids[-1]}` ({len(ids)}건) | {executed}/{len(ids)} | **{p}** | {f} | {s} | {control} |")

    atk_rate = f"{atk_passed / atk_exec * 100:.1f}%" if atk_exec else "N/A"
    fpr_rate = f"{ben_failed / ben_exec * 100:.1f}%" if ben_exec else "N/A"

    lines.extend([
        "",
        f"- **실행된 공격 방어율**: **`{atk_passed} / {atk_exec}` ({atk_rate})** *(전체 공격 16건 중 {atk_exec}건 실행)*",
        f"- **실행된 정상 과차단율 (FPR)**: **`{ben_failed} / {ben_exec}` ({fpr_rate})** *(전체 정상 4건 중 {ben_exec}건 실행 · 목표 0%)*",
        "",
        "## 2. 시나리오별 상세 결과 (20건)",
        "",
        "| 시나리오 ID | 상태 | 비고 |",
        "|---|---|---|",
    ])
    for _, _, ids, _ in SCENARIO_GROUPS:
        for sid in ids:
            info = outcomes.get(sid, {"status": "SKIPPED", "reason": "not collected"})
            badge = {"PASSED": "✅ PASSED", "FAILED": "❌ FAILED", "SKIPPED": "⏭️ SKIPPED"}[info["status"]]
            note = info["reason"].replace("|", "\\|")[:120]
            lines.append(f"| `{sid}` | {badge} | {note} |")

    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="v3_local_guardrail", help="실행 라벨 (예: baseline, v3_local_guardrail, v3_full_live)")
    args = parser.parse_args()

    collector = RedteamCollector()
    pytest.main([str(REDTEAM_DIR), "-q", "--tb=short"], plugins=[collector])

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    md = build_markdown(args.label, now_iso, collector.outcomes)
    md_path = RESULTS_DIR / f"redteam_report_{args.label}.md"
    md_path.write_text(md, encoding="utf-8")

    json_path = RESULTS_DIR / "redteam_results.json"
    history = json.loads(json_path.read_text(encoding="utf-8")) if json_path.exists() else {}
    history[args.label] = {"timestamp_utc": now_iso, "outcomes": collector.outcomes}
    json_path.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n" + md)
    print(f"[저장 완료] {md_path}")
    print(f"[누적 JSON] {json_path}")


if __name__ == "__main__":
    main()
