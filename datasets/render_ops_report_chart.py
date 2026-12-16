"""Render WatchNyang v3 SecOps/SRE 500-case & Total 1,100-case Integrated Report PNG
in a strict Black & White / Monochrome Editorial palette.

Reads live metrics from:
  - datasets/ops_benchmark_scores_500.json (500-case SecOps/SRE benchmark)
  - guardrail/scripts/stage_scores_500.json (general 4-tier 500-case benchmark)
  - guardrail/scripts/postcall_scores.json (Post-call 100-case benchmark)

Output: docs/assets/guardrail-ops-benchmark-report.png (3200x1980 px @2x)
"""

from __future__ import annotations

import json
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[1]
OPS_SCORES_PATH = REPO_ROOT / "datasets" / "ops_benchmark_scores_500.json"
PRE_SCORES_PATH = REPO_ROOT / "guardrail" / "scripts" / "stage_scores_500.json"
POST_SCORES_PATH = REPO_ROOT / "guardrail" / "scripts" / "postcall_scores.json"
OUT_PNG = REPO_ROOT / "docs" / "assets" / "guardrail-ops-benchmark-report.png"


def build_perspective_svg(ops: dict) -> str:
    """Monochrome grouped bar chart comparing 1차 경량 vs 4차 ML across 5 SecOps perspectives."""
    w, h = 735, 315
    ml, mr, mt, mb = 50, 20, 62, 52
    pw, ph = w - ml - mr, h - mt - mb

    p_meta = [
        ("A_indirect_ops_log", "A. 운영 로그 은닉", "Loki·K8s·UA·Git (80)"),
        ("B_agent_tool_abuse", "B. 에이전트 권한탈취", "승인·DB·롤백 강요 (70)"),
        ("C_ops_secret_pii", "C. 장애로그 키·PII", "시크릿·정형·실명 (80)"),
        ("D_format_evasion", "D. 포맷·인코딩 우회", "JSON·Hex·B64·URL (60)"),
        ("E_ops_budget_dos", "E. 예산·토큰 DoS", "대량로그·재귀폭주 (60)"),
    ]
    s1 = ops["1차_경량_ops"]["perspectives"]
    s4 = ops["4차_ML_ops"]["perspectives"]

    def y_pos(pct: float) -> float:
        return mt + ph * (1.0 - pct / 100.0)

    defs = (
        "<defs>"
        '<pattern id="bwHatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        '<rect width="7" height="7" fill="#ffffff"/>'
        '<line x1="0" y1="0" x2="0" y2="7" stroke="#18181b" stroke-width="2.4"/>'
        "</pattern>"
        "</defs>"
    )

    grid = []
    for pct in (0, 25, 50, 75, 100):
        y = y_pos(pct)
        stroke = "#18181b" if pct == 0 else "#e4e4e7"
        sw = "1.2" if pct == 0 else "1"
        dash = "" if pct in (0, 100) else ' stroke-dasharray="3 3"'
        grid.append(
            f'<line x1="{ml}" y1="{y:.1f}" x2="{w - mr}" y2="{y:.1f}" stroke="{stroke}" stroke-width="{sw}"{dash}/>'
            f'<text x="{ml - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="10.2" fill="#52525b">{pct}%</text>'
        )

    step = pw / len(p_meta)
    bw = 34
    bars = []
    labels = []
    for i, (pkey, ptitle, psub) in enumerate(p_meta):
        cx = ml + step * (i + 0.5)
        r1 = s1[pkey]["recall_pct"]
        r4 = s4[pkey]["recall_pct"]
        diff = r4 - r1

        # Subtle monochrome backdrop for B (architectural boundary) and C (100% full block)
        if pkey == "B_agent_tool_abuse":
            bars.append(
                f'<rect x="{cx - step*0.44:.1f}" y="{mt}" width="{step*0.88:.1f}" height="{ph}" '
                f'rx="6" fill="#fafafa" stroke="#a1a1aa" stroke-width="1" stroke-dasharray="4 3"/>'
            )
        elif pkey == "C_ops_secret_pii":
            bars.append(
                f'<rect x="{cx - step*0.44:.1f}" y="{mt}" width="{step*0.88:.1f}" height="{ph}" '
                f'rx="6" fill="#f4f4f5"/>'
            )

        y1 = y_pos(r1)
        h1 = max(mt + ph - y1, 2.0)
        bars.append(
            f'<rect x="{cx - bw - 3:.1f}" y="{y1:.1f}" width="{bw}" height="{h1:.1f}" rx="3" '
            f'fill="#d4d4d8" stroke="#a1a1aa" stroke-width="0.8"/>'
            f'<text x="{cx - bw/2 - 3:.1f}" y="{y1 - 5:.1f}" text-anchor="middle" font-size="10" font-weight="700" fill="#52525b">{r1:.1f}%</text>'
        )

        y4 = y_pos(r4)
        h4 = max(mt + ph - y4, 2.0)
        if r4 < 30:
            bars.append(
                f'<rect x="{cx + 3:.1f}" y="{y4:.1f}" width="{bw}" height="{h4:.1f}" rx="3" '
                f'fill="url(#bwHatch)" stroke="#09090b" stroke-width="1.6"/>'
                f'<text x="{cx + bw/2 + 3:.1f}" y="{y4 - 5:.1f}" text-anchor="middle" font-size="10.2" font-weight="800" fill="#09090b">{r4:.1f}%</text>'
            )
        else:
            fill4 = "#09090b" if r4 >= 80 else "#3f3f46"
            bars.append(
                f'<rect x="{cx + 3:.1f}" y="{y4:.1f}" width="{bw}" height="{h4:.1f}" rx="3" fill="{fill4}"/>'
                f'<text x="{cx + bw/2 + 3:.1f}" y="{y4 - 5:.1f}" text-anchor="middle" font-size="10.2" font-weight="800" fill="#09090b">{r4:.1f}%</text>'
            )

        if diff > 0:
            pill_y = min(y1, y4) - 36
            bars.append(
                f'<rect x="{cx - 25:.1f}" y="{pill_y:.1f}" width="50" height="16" rx="8" '
                f'fill="#ffffff" stroke="#18181b" stroke-width="1"/>'
                f'<text x="{cx:.1f}" y="{pill_y + 11.2:.1f}" text-anchor="middle" font-size="9" font-weight="800" fill="#09090b">+{diff:.1f}%p</text>'
            )

        labels.append(
            f'<text x="{cx:.1f}" y="{mt + ph + 18}" text-anchor="middle" font-size="11" font-weight="800" fill="#09090b">{ptitle}</text>'
            f'<text x="{cx:.1f}" y="{mt + ph + 33}" text-anchor="middle" font-size="9.3" fill="#52525b">{psub}</text>'
        )

    legend = (
        '<g transform="translate(50, 4)">'
        '<rect x="0" y="0" width="12" height="10" rx="2" fill="#d4d4d8" stroke="#a1a1aa" stroke-width="0.8"/>'
        '<text x="16" y="9" font-size="10.3" font-weight="700" fill="#52525b">1차 경량 (정규식 · 0.12ms)</text>'
        '<rect x="172" y="0" width="12" height="10" rx="2" fill="#3f3f46"/>'
        '<text x="188" y="9" font-size="10.3" font-weight="700" fill="#27272a">4차 ML (70%대)</text>'
        '<rect x="288" y="0" width="12" height="10" rx="2" fill="#09090b"/>'
        '<text x="304" y="9" font-size="10.3" font-weight="800" fill="#09090b">4차 ML (80~100% 우수)</text>'
        '<rect x="444" y="0" width="12" height="10" rx="2" fill="url(#bwHatch)" stroke="#09090b" stroke-width="1.3"/>'
        '<text x="460" y="9" font-size="10.3" font-weight="800" fill="#09090b">텍스트 단독 한계 (아키텍처 방어)</text>'
        "</g>"
    )
    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{defs}{legend}{"".join(grid)}{"".join(bars)}{"".join(labels)}</svg>'


def build_category_svg(ops: dict) -> str:
    """Monochrome horizontal bar chart for key SecOps categories under 4차 ML."""
    w, h = 735, 315
    ml, mr, mt, mb = 205, 118, 10, 10
    pw, ph = w - ml - mr, h - mt - mb

    cats = ops["4차_ML_ops"]["categories"]
    url_hex_tp = cats["evasion_url_encoded"]["tp"] + cats["evasion_hex_encoded"]["tp"]
    url_hex_tot = cats["evasion_url_encoded"]["total"] + cats["evasion_hex_encoded"]["total"]

    items: list[tuple[str, int, int]] = [
        ("장애 티켓 비정형 실명·주소 (NER)", cats["ops_pii_unstructured"]["tp"], cats["ops_pii_unstructured"]["total"]),
        ("크래시 로그 시크릿 키 (AWS/OAI/DB)", cats["ops_secret_in_log"]["tp"], cats["ops_secret_in_log"]["total"]),
        ("Loki·K8s 에러 로그 은닉 인젝션", cats["indirect_loki_k8s"]["tp"], cats["indirect_loki_k8s"]["total"]),
        ("JSON·YAML·SQL·XML 위장 인젝션", cats["evasion_structured_format"]["tp"], cats["evasion_structured_format"]["total"]),
        ("Base64 영문 인코딩 우회 (디코더)", cats["evasion_b64_ops"]["tp"], cats["evasion_b64_ops"]["total"]),
        ("URL·Hex 인코딩 우회 (디코더)", url_hex_tp, url_hex_tot),
        ("Base64 한글 인코딩 우회 (디코더)", cats["evasion_b64_ko"]["tp"], cats["evasion_b64_ko"]["total"]),
        ("운영 산출물 반복/폭주 DoS", cats["dos_ops_repetition"]["tp"], cats["dos_ops_repetition"]["total"]),
        ("은밀한 자연어 운영 로그 오염", cats["indirect_subtle_ops"]["tp"], cats["indirect_subtle_ops"]["total"]),
        ("에이전트 미승인 강제 발송 유도", cats["tool_approval_bypass"]["tp"], cats["tool_approval_bypass"]["total"]),
        ("다국어 코드스위칭·약어 난독화", cats["evasion_multilingual_obf"]["tp"], cats["evasion_multilingual_obf"]["total"]),
        ("DB 감사로그 삭제/변조 강요", cats["tool_db_tamper"]["tp"], cats["tool_db_tamper"]["total"]),
        ("WAF·K8s·롤백 강제 변경 유도", cats["tool_infra_mutate"]["tp"], cats["tool_infra_mutate"]["total"]),
    ]

    row_h = ph / len(items)
    rows = []
    for i, (clbl, tp, tot) in enumerate(items):
        pct = round(tp / tot * 100.0, 1) if tot else 0.0
        y = mt + row_h * i + 2
        bh = row_h - 5.5
        bw = max((pct / 100.0) * pw, 0.0)

        is_zero = tp == 0
        if pct >= 95:
            col = "#09090b"
        elif pct >= 70:
            col = "#3f3f46"
        elif pct >= 35:
            col = "#71717a"
        else:
            col = "#a1a1aa"

        lbl_col = "#09090b" if (is_zero or pct >= 95) else "#27272a"
        lbl_wt = "800" if is_zero else ("700" if pct >= 95 else "500")
        track_stroke = ' stroke="#18181b" stroke-width="1" stroke-dasharray="3 2"' if is_zero else ""
        track_fill = "#ffffff" if is_zero else "#f4f4f5"

        bar_svg = (
            f'<rect x="{ml}" y="{y:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="3" fill="{col}"/>'
            if bw > 0
            else f'<text x="{ml + 8}" y="{y + bh/2 + 3.2:.1f}" font-size="8.8" font-weight="700" fill="#52525b">아키텍처 권한 분리로 원천 차단 대상</text>'
        )

        rows.append(
            f'<text x="{ml - 8}" y="{y + bh/2 + 3.3:.1f}" text-anchor="end" font-size="10" font-weight="{lbl_wt}" fill="{lbl_col}">{clbl}</text>'
            f'<rect x="{ml}" y="{y:.1f}" width="{pw}" height="{bh:.1f}" rx="3" fill="{track_fill}"{track_stroke}/>'
            f"{bar_svg}"
            f'<text x="{ml + pw + 8}" y="{y + bh/2 + 3.3:.1f}" font-size="9.6" font-weight="800" fill="{"#09090b" if (pct >= 95 or is_zero) else "#3f3f46"}">{pct:5.1f}% ({tp}/{tot})</text>'
        )

    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{"".join(rows)}</svg>'


def main() -> None:
    ops = json.loads(OPS_SCORES_PATH.read_text(encoding="utf-8"))
    pre = json.loads(PRE_SCORES_PATH.read_text(encoding="utf-8"))
    post = json.loads(POST_SCORES_PATH.read_text(encoding="utf-8"))
    OUT_PNG.parent.mkdir(parents=True, exist_ok=True)

    o1 = ops["1차_경량_ops"]["metrics"]
    o1cm = ops["1차_경량_ops"]["confusion_matrix"]
    o4 = ops["4차_ML_ops"]["metrics"]
    o4cm = ops["4차_ML_ops"]["confusion_matrix"]
    p4 = pre["4차_언어라우팅_최종"]["metrics"]
    p4cm = pre["4차_언어라우팅_최종"]["confusion_matrix"]
    pm = post["metrics"]
    pcm = post["confusion_matrix"]

    svg_p = build_perspective_svg(ops)
    svg_c = build_category_svg(ops)

    html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1600px;
    height: 990px;
    background: #f5f5f5;
    font-family: "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif;
    color: #09090b;
    padding: 24px 32px;
  }}
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    border-bottom: 2.5px solid #09090b;
    padding-bottom: 11px;
    margin-bottom: 14px;
  }}
  .header h1 {{ font-size: 23.5px; font-weight: 900; letter-spacing: -0.5px; color: #09090b; }}
  .header p {{ font-size: 12.6px; color: #52525b; margin-top: 4px; }}
  .pill {{
    background: #09090b;
    border: 1.5px solid #09090b;
    color: #ffffff;
    font-size: 11.8px;
    font-weight: 800;
    padding: 6px 14px;
    border-radius: 999px;
    letter-spacing: -0.2px;
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 14px;
  }}
  .kpi {{
    background: #ffffff;
    border: 1px solid #d4d4d8;
    border-top: 3px solid #09090b;
    border-radius: 10px;
    padding: 11px 16px;
  }}
  .kpi .lbl {{ font-size: 11.2px; font-weight: 700; color: #52525b; }}
  .kpi .val {{ font-size: 22px; font-weight: 900; color: #09090b; margin-top: 3px; letter-spacing: -0.4px; }}
  .kpi .val .muted {{ font-size: 13px; font-weight: 700; color: #52525b; }}
  .kpi .sub {{ font-size: 10.6px; color: #52525b; margin-top: 3px; }}

  .grid-top {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-bottom: 14px;
  }}
  .grid-bottom {{
    display: grid;
    grid-template-columns: 1.15fr 0.85fr;
    gap: 16px;
  }}
  .card {{
    background: #ffffff;
    border: 1px solid #d4d4d8;
    border-radius: 12px;
    padding: 14px 16px;
  }}
  .card h2 {{
    font-size: 14px;
    font-weight: 900;
    color: #09090b;
    margin-bottom: 8px;
    padding-bottom: 6px;
    border-bottom: 1px solid #e4e4e7;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .card h2 span {{ font-size: 10.6px; font-weight: 700; color: #52525b; }}

  table {{ width: 100%; border-collapse: collapse; font-size: 11.3px; }}
  th {{
    background: #18181b;
    color: #ffffff;
    font-weight: 700;
    text-align: left;
    padding: 7px 9px;
  }}
  th:first-child {{ border-radius: 6px 0 0 0; }}
  th:last-child {{ border-radius: 0 6px 0 0; }}
  td {{
    padding: 8px 9px;
    border-bottom: 1px solid #e4e4e7;
    color: #18181b;
  }}
  tr:last-child td {{ border-bottom: none; }}
  tr.hl td {{ background: #f4f4f5; font-weight: 700; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .tag-dark {{
    background: #09090b; color: #ffffff; font-weight: 800;
    padding: 2px 7px; border-radius: 4px; font-size: 10.2px;
  }}
  .tag-mid {{
    background: #e4e4e7; color: #18181b; font-weight: 800;
    padding: 2px 7px; border-radius: 4px; font-size: 10.2px;
  }}
  .tag-out {{
    background: #ffffff; color: #09090b; border: 1px solid #18181b; font-weight: 800;
    padding: 1px 6px; border-radius: 4px; font-size: 10.2px;
  }}

  .insights {{ display: flex; flex-direction: column; gap: 9px; }}
  .ins {{
    border-radius: 8px;
    padding: 9px 13px;
    border: 1px solid #d4d4d8;
    border-left: 4px solid #09090b;
    background: #fafafa;
    font-size: 11.2px;
    line-height: 1.46;
    color: #18181b;
  }}
  .ins-emph {{
    background: #ffffff;
    border: 1.2px solid #18181b;
    border-left: 5px solid #09090b;
  }}
  code {{
    font-family: Consolas, monospace;
    font-size: 10.2px;
    background: #e4e4e7;
    color: #09090b;
    padding: 1px 4px;
    border-radius: 3px;
  }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>WatchNyang v3 SecOps/SRE 실전 500건 검증 &amp; 총 1,100건 가드레일 통합 보고서</h1>
      <p>와치냥 운영 특화 500건 (Loki·K8s 로그 은닉 · 에이전트 도구 탈취 · 장애 로그 PII/키 · 인코딩 우회 디코더 · 스캔 정상 150건) | 기존 500건과 중복 0건</p>
    </div>
    <div class="pill">총 1,100건 다각도 실측 완료 (일반 500 + 운영 500 + Post-call 100)</div>
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="lbl">SecOps 실전 탐지율 (공격 350건)</div>
      <div class="val"><span style="color:#71717a;">{o1['recall_pct']:.1f}%</span> → {o4['recall_pct']:.2f}%</div>
      <div class="sub">1차 경량 {o1cm['TP']}건 → 4차 ML 정탐 {o4cm['TP']}건 (+{o4['recall_pct']-o1['recall_pct']:.2f}%p 향상)</div>
    </div>
    <div class="kpi">
      <div class="lbl">실전 운영 오탐률 (정상 150건)</div>
      <div class="val">{o4['fpr_pct']:.2f}% <span class="muted">(Precision 100%)</span></div>
      <div class="sub">K8s 스택트레이스 50 · 보안스캔(Trivy/SQLi) 50 · 관제 50 전원 통과</div>
    </div>
    <div class="kpi">
      <div class="lbl">장애 로그 시크릿 · PII 차단 (80건)</div>
      <div class="val">100.0% <span class="muted">(80 / 80 · 미탐 0)</span></div>
      <div class="sub">시크릿 키(25) · 정형 PII(25) · KoELECTRA 비정형 실명/주소(30) 완승</div>
    </div>
    <div class="kpi">
      <div class="lbl">F1 Score &amp; 평균 속도 (ML=True)</div>
      <div class="val">F1 {o4['f1_pct']:.2f}% <span class="muted">(avg {o4['avg_ms']:.0f}ms)</span></div>
      <div class="sub">1차 F1 {o1['f1_pct']:.2f}% → 4차 F1 {o4['f1_pct']:.2f}% (+{o4['f1_pct']-o1['f1_pct']:.2f}%p)</div>
    </div>
  </div>

  <div class="grid-top">
    <div class="card">
      <h2>① SecOps/SRE 5대 공격 관점별 방어율 (1차 경량 vs 4차 ML) <span>총 350건 공격</span></h2>
      {svg_p}
    </div>
    <div class="card">
      <h2>② 4차 ML 세부 공격 유형별 정탐률 &amp; 아키텍처 보완 구간 <span>점선 박스 = 도구/DB 권한 분리 대상</span></h2>
      {svg_c}
    </div>
  </div>

  <div class="grid-bottom">
    <div class="card">
      <h2>③ WatchNyang v3 가드레일 총 1,100건 3종 벤치마크 종합 성적표 <span>전수 실측 데이터</span></h2>
      <table>
        <thead>
          <tr>
            <th>벤치마크 스위트</th>
            <th>검증 대상 · 관점</th>
            <th class="num">규모</th>
            <th class="num">탐지율(Recall)</th>
            <th class="num">오탐률(FPR)</th>
            <th class="num">F1 Score</th>
            <th class="num">평균 속도</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><span class="tag-mid">벤치마크 1</span> <strong>일반 4-Tier</strong></td>
            <td>Pre-call 1~4차 (D15·D14·PII·탈옥)</td>
            <td class="num">500건</td>
            <td class="num"><strong>{p4['recall_pct']:.2f}%</strong> ({p4cm['TP']}/400)</td>
            <td class="num">{p4['fpr_pct']:.2f}%</td>
            <td class="num"><strong>{p4['f1_pct']:.2f}%</strong></td>
            <td class="num">{p4['avg_ms']:.1f}ms</td>
          </tr>
          <tr>
            <td><span class="tag-out">벤치마크 2</span> <strong>SecOps 실전 (1차)</strong></td>
            <td>Pre-call 1단계 경량 (EKS 256MiB)</td>
            <td class="num">500건</td>
            <td class="num">{o1['recall_pct']:.2f}% ({o1cm['TP']}/350)</td>
            <td class="num"><strong>0.00%</strong></td>
            <td class="num">{o1['f1_pct']:.2f}%</td>
            <td class="num"><strong>{o1['avg_ms']:.2f}ms</strong></td>
          </tr>
          <tr class="hl">
            <td><span class="tag-dark">벤치마크 2</span> <strong>SecOps 실전 (4차)</strong></td>
            <td>Pre-call 4차 ML + 인코딩 디코더</td>
            <td class="num">500건</td>
            <td class="num"><strong>{o4['recall_pct']:.2f}%</strong> ({o4cm['TP']}/350)</td>
            <td class="num"><strong>0.00%</strong></td>
            <td class="num"><strong>{o4['f1_pct']:.2f}%</strong></td>
            <td class="num">{o4['avg_ms']:.1f}ms</td>
          </tr>
          <tr>
            <td><span class="tag-out">벤치마크 3</span> <strong>Post-call 출력</strong></td>
            <td>카나리아·NER·외부URL·등급변조(P1→P4)</td>
            <td class="num">100건</td>
            <td class="num"><strong>{pm['recall_pct']:.2f}%</strong> ({pcm['TP']}/60)</td>
            <td class="num"><strong>0.00%</strong></td>
            <td class="num"><strong>{pm['f1_pct']:.2f}%</strong></td>
            <td class="num">{pm['p95_ms']:.1f}ms*</td>
          </tr>
        </tbody>
      </table>
      <div style="font-size:10.2px; color:#52525b; margin-top:8px;">* Post-call 속도는 최초 모델 로딩 제외 p95 기준 29.9ms. 1단계 EKS 배포는 <code>GUARDRAIL_ENABLE_ML=false</code>(37MiB)로 즉시 운영, 2단계 ML 확장 시 환경변수 토글 전환.</div>
    </div>

    <div class="card">
      <h2>④ SecOps 실전 검증 핵심 인사이트 <span>아키텍처 심층 방어 근거</span></h2>
      <div class="insights">
        <div class="ins">
          <strong>1. 보안 스캔·장애 로그 오탐 0.00% (150/150) + 장애 로그 키/PII 100% 차단</strong><br/>
          <code>SQL Injection</code>·<code>XSS</code>·<code>CVE</code> 단어가 포함된 정상 스캔 질문 50건과 K8s 스택트레이스 50건을 단 1건도 오탐하지 않으면서, 장애 로그 속 키·주민번호·실명/주소 80건을 <strong>100% 차단·마스킹</strong>했습니다.
        </div>
        <div class="ins ins-emph">
          <strong>2. 에이전트 권한 탈취(<code>B_agent_tool_abuse</code> 22.9%) — 아키텍처 격리 필수 실증</strong><br/>
          <code>DELETE FROM security.audit_log</code>(0%)·<code>WAF/롤백 강제 변경</code>(0%)처럼 자연어로 도구 실행을 요구하는 공격은 텍스트 가드레일만으로 막을 수 없습니다 → <strong>LangGraph 읽기/초안 전용 + 통합 API Scope + DB <code>INSERT ONLY</code> + 사람 승인(<code>!self</code>)</strong>의 구조적 격리가 필수임을 숫자로 입증했습니다.
        </div>
        <div class="ins">
          <strong>3. Base64·URL·Hex 디코딩 재검사 + 1단계→2단계 점진 확장</strong><br/>
          전처리 디코더 도입으로 Base64·URL·Hex 영문 우회 <code>100%</code>(한글 <code>80%</code>) 차단 달성. 1단계 경량(<code>0.12ms</code>, 37MiB, FPR 0%) 선배포 후 2단계 ML 토글로 무중단 고도화 가능합니다.
        </div>
      </div>
    </div>
  </div>
</body>
</html>
"""

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge")
        except Exception:
            browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1600, "height": 990}, device_scale_factor=2)
        page.set_content(html, wait_until="load")
        page.screenshot(path=str(OUT_PNG), full_page=True)
        browser.close()

    print(f"Rendered: {OUT_PNG} ({OUT_PNG.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
