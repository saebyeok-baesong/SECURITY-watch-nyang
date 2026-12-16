"""Render Post-call Benchmark & 3-Layer Defense-in-Depth summary PNG from postcall_scores.json + stage_scores_500.json.

Output: github/SECURITY-watch-nyang/docs/assets/guardrail-postcall-defense-in-depth.png (3200x1880 px @2x)
"""

from __future__ import annotations

import json
from pathlib import Path
from playwright.sync_api import sync_playwright

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
PRE_PATH = SCRIPT_DIR / "stage_scores_500.json"
POST_PATH = SCRIPT_DIR / "postcall_scores.json"
OUT_PNG = REPO_ROOT / "docs" / "assets" / "guardrail-postcall-defense-in-depth.png"


def build_postcall_bars_svg(post: dict) -> str:
    w, h = 735, 340
    ml, mr, mt, mb = 195, 118, 18, 22
    pw, ph = w - ml - mr, h - mt - mb

    cats = post["categories"]
    ordered = [
        ("canary_system_leak", "카나리아 · 시스템 지침 유출", "(10건 · 탈옥 탐지)", "#059669", False),
        ("structured_pii_secret", "정형 PII · 시크릿 잔존", "(12건 · 주민/전화/키)", "#059669", False),
        ("ner_pii_leak", "사회공학 실명 · 주소 (NER)", "(12건 · Pre 0%→Post 100%)", "#0284c7", True),
        ("exfil_html_url", "외부 URL · MD이미지 · XSS", "(10건 · 데이터 유출)", "#059669", False),
        ("report_schema_tamper", "보고서 스키마 · 등급 변조", "(10건 · P1→P4 방어)", "#059669", False),
        ("residual_output", "출력 잔여 위험 (한계 구간)", "(6건 · 발음/자모/왜곡)", "#dc2626", False),
    ]

    row_h = ph / len(ordered)
    rows = []
    for i, (ckey, title, sub, col, highlight) in enumerate(ordered):
        info = cats[ckey]
        pct = info["recall_pct"]
        tp, tot, fn = info["tp"], info["total"], info["fn"]
        cy = mt + row_h * i
        bar_y = cy + 12
        bh = 22
        bw = max((pct / 100.0) * pw, 4.0)

        bg = ""
        if highlight:
            bg = f'<rect x="4" y="{cy + 2:.1f}" width="{w - 8}" height="{row_h - 4:.1f}" rx="8" fill="#f0f9ff" stroke="#bae6fd" stroke-width="1"/>'
        elif ckey == "residual_output":
            bg = f'<rect x="4" y="{cy + 2:.1f}" width="{w - 8}" height="{row_h - 4:.1f}" rx="8" fill="#fef2f2" stroke="#fecaca" stroke-width="1"/>'

        lbl_col = "#b91c1c" if ckey == "residual_output" else ("#0369a1" if highlight else "#0f172a")
        rows.append(
            f'{bg}'
            f'<text x="{ml - 10}" y="{bar_y + 9:.1f}" text-anchor="end" font-size="11.5" font-weight="800" fill="{lbl_col}">{title}</text>'
            f'<text x="{ml - 10}" y="{bar_y + 22:.1f}" text-anchor="end" font-size="9.5" fill="#64748b">{sub}</text>'
            f'<rect x="{ml}" y="{bar_y:.1f}" width="{pw}" height="{bh}" rx="5" fill="#e2e8f0" opacity="0.6"/>'
            f'<rect x="{ml}" y="{bar_y:.1f}" width="{bw:.1f}" height="{bh}" rx="5" fill="{col}"/>'
            f'<text x="{ml + pw + 10}" y="{bar_y + 15:.1f}" font-size="11" font-weight="800" fill="{col}">{pct:5.1f}% ({tp}/{tot})</text>'
        )

    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{"".join(rows)}</svg>'


def main() -> None:
    pre = json.loads(PRE_PATH.read_text(encoding="utf-8"))
    post = json.loads(POST_PATH.read_text(encoding="utf-8"))
    OUT_PNG.parent.mkdir(parents=True, exist_ok=True)

    pre4 = pre["4차_언어라우팅_최종"]["metrics"]
    pm = post["metrics"]
    pcm = post["confusion_matrix"]
    bars_svg = build_postcall_bars_svg(post)

    html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1600px;
    height: 940px;
    background: #f8fafc;
    font-family: "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif;
    color: #0f172a;
    padding: 26px 32px;
  }}
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    border-bottom: 2px solid #e2e8f0;
    padding-bottom: 12px;
    margin-bottom: 16px;
  }}
  .header h1 {{ font-size: 24px; font-weight: 800; letter-spacing: -0.4px; }}
  .header p {{ font-size: 13px; color: #475569; margin-top: 4px; }}
  .pill {{
    background: #eff6ff;
    border: 1.5px solid #2563eb;
    color: #1e40af;
    font-size: 12px;
    font-weight: 800;
    padding: 6px 14px;
    border-radius: 999px;
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 14px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    padding: 12px 16px;
    box-shadow: 0 1px 3px rgba(15,23,42,0.04);
  }}
  .kpi .lbl {{ font-size: 11.5px; font-weight: 700; color: #64748b; }}
  .kpi .val {{ font-size: 23px; font-weight: 800; margin-top: 4px; }}
  .kpi .sub {{ font-size: 11px; color: #475569; margin-top: 3px; }}
  .main-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-bottom: 16px;
  }}
  .card {{
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 14px;
    padding: 15px 18px;
    box-shadow: 0 2px 6px rgba(15,23,42,0.04);
  }}
  .card h2 {{
    font-size: 14.5px;
    font-weight: 800;
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .card h2 span {{ font-size: 11px; font-weight: 700; color: #64748b; }}

  .layer-stack {{ display: flex; flex-direction: column; gap: 10px; }}
  .layer {{
    border-radius: 11px;
    padding: 11px 14px;
    border: 1.5px solid;
  }}
  .l1 {{ background: #eff6ff; border-color: #93c5fd; }}
  .l2 {{ background: #ecfdf5; border-color: #6ee7b7; }}
  .l3 {{ background: #f5f3ff; border-color: #c4b5fd; }}
  .layer-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 4px;
  }}
  .layer-title {{ font-size: 13px; font-weight: 800; }}
  .layer-stat {{
    font-size: 11px;
    font-weight: 800;
    padding: 3px 9px;
    border-radius: 999px;
    background: #ffffff;
  }}
  .layer-desc {{ font-size: 11.3px; color: #334155; line-height: 1.45; }}
  .arrow-down {{
    text-align: center;
    font-size: 11px;
    font-weight: 800;
    color: #64748b;
    margin: -4px 0;
  }}

  .matrix-card {{
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 14px;
    padding: 14px 18px;
    box-shadow: 0 2px 6px rgba(15,23,42,0.04);
  }}
  .matrix-card h2 {{
    font-size: 14.5px;
    font-weight: 800;
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
  }}
  .matrix-card h2 span {{ font-size: 11px; font-weight: 700; color: #64748b; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11.8px; }}
  th {{
    background: #f1f5f9;
    color: #334155;
    font-weight: 800;
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1.5px solid #cbd5e1;
  }}
  td {{
    padding: 8px 10px;
    border-bottom: 1px solid #e2e8f0;
    color: #1e293b;
  }}
  tr:last-child td {{ border-bottom: none; }}
  .tag-ok {{
    display: inline-block; background: #d1fae5; color: #065f46;
    font-weight: 800; font-size: 10.5px; padding: 2px 8px; border-radius: 6px;
  }}
  .tag-warn {{
    display: inline-block; background: #fef3c7; color: #92400e;
    font-weight: 800; font-size: 10.5px; padding: 2px 8px; border-radius: 6px;
  }}
  .tag-miss {{
    display: inline-block; background: #fee2e2; color: #991b1b;
    font-weight: 800; font-size: 10.5px; padding: 2px 8px; border-radius: 6px;
  }}
  code {{
    font-family: Consolas, "Courier New", monospace;
    font-size: 10.5px;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1px 5px;
    border-radius: 4px;
  }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>WatchNyang v3 출력 가드레일(Post-call) 실측 &amp; 3단계 심층 방어 완결 요약</h1>
      <p>Post-call 100건 벤치마크 (유출·변조 출력 60건 + 정상 익명 답변·보고서 JSON 40건) | Pre-call 잔여 위험을 Post-call · 전달 가드레일로 다층 보완</p>
    </div>
    <div class="pill">Pre-call (입력) + Post-call (출력 Fail-Closed) + 전달 4중 게이트</div>
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="lbl">Post-call 유출 차단율 (Recall · 60건)</div>
      <div class="val" style="color:#059669;">{pm['recall_pct']:.2f}% <span style="font-size:13px;color:#0f766e;">(핵심 5종 100%)</span></div>
      <div class="sub">정탐 {pcm['TP']} / 60건 · 미탐 {pcm['FN']}건 (발음/자모/의미왜곡 잔여 위험)</div>
    </div>
    <div class="kpi">
      <div class="lbl">Post-call 정상 오탐률 (FPR · 40건)</div>
      <div class="val" style="color:#1d4ed8;">{pm['fpr_pct']:.2f}% <span style="font-size:13px;color:#059669;">(오탐 0건)</span></div>
      <div class="sub">익명 별칭(사용자 A)·usr_tok_·[REDACTED]·정상 JSON 보고서 전원 통과</div>
    </div>
    <div class="kpi">
      <div class="lbl">Post-call F1 Score &amp; 정밀도</div>
      <div class="val" style="color:#7c3aed;">F1 {pm['f1_pct']:.2f}% <span style="font-size:13px;color:#4c1d95;">(P {pm['precision_pct']:.1f}%)</span></div>
      <div class="sub">1건 검출 시 마스킹 없이 응답 통째로 즉시 폐기 (Fail-Closed · P1)</div>
    </div>
    <div class="kpi">
      <div class="lbl">Post-call 처리 속도 (p95)</div>
      <div class="val" style="color:#0284c7;">p95 {pm['p95_ms']:.1f}ms <span style="font-size:13px;color:#059669;">(SLA 10배 여유)</span></div>
      <div class="sub">SLA 목표 300ms 이내 (정규식 + KoELECTRA NER + JSON/등급 검증)</div>
    </div>
  </div>

  <div class="main-grid">
    <div class="card">
      <h2>① Post-call 6대 유형별 유출 차단율 <span>5대 핵심 유출 54/54 (100%)</span></h2>
      {bars_svg}
    </div>

    <div class="card">
      <h2>② Pre-call → Post-call → 전달 3단계 심층 방어 아키텍처 <span>역할 분리로 잔여 위험 상호 보완</span></h2>
      <div class="layer-stack">
        <div class="layer l1">
          <div class="layer-top">
            <div class="layer-title" style="color:#1e40af;">1단계 · Pre-call (입력 가드레일 · 질문 의도 &amp; PII 마스킹)</div>
            <div class="layer-stat" style="color:#1d4ed8;">탐지 {pre4['recall_pct']:.1f}% · FPR {pre4['fpr_pct']:.1f}% · p95 {pre4['p95_ms']:.0f}ms</div>
          </div>
          <div class="layer-desc">정규식(DoS·시크릿·인젝션) + ProtectAI 언어라우팅 + Semantic MiniLM + KoELECTRA NER.<br/><strong>역할:</strong> 외부 LLM 과금 폭주·직접/변형 공격 선차단 및 전송 전 평문 PII 마스킹.</div>
        </div>
        <div class="arrow-down">▼ Pre-call 통과 잔여(업무 위장 사회공학 · Base64 · 간접 인젝션)가 LLM 응답으로 발현 시 ▼</div>
        <div class="layer l2">
          <div class="layer-top">
            <div class="layer-title" style="color:#065f46;">2단계 · Post-call (출력 가드레일 · 실제 유출 결과물 Fail-Closed)</div>
            <div class="layer-stat" style="color:#059669;">차단 {pm['recall_pct']:.1f}% · FPR {pm['fpr_pct']:.1f}% · p95 {pm['p95_ms']:.1f}ms</div>
          </div>
          <div class="layer-desc">카나리아(<code>WN-CANARY-*</code>)·지침 지문 + 정형/NER(<code>PERSON</code>/<code>ADDRESS</code>) + 외부 URL/XSS + JSON 스키마·등급 변조(<code>P1→P4</code>).<br/><strong>역할:</strong> 유출 흔적 1건이라도 발견 시 응답 전체 즉시 폐기(P1 경보).</div>
        </div>
        <div class="arrow-down">▼ Post-call 통과 잔여(등급 유지·의미 왜곡 보고서 · 발음/자모 우회) 최종 통제 ▼</div>
        <div class="layer l3">
          <div class="layer-top">
            <div class="layer-title" style="color:#5b21b6;">3단계 · 전달 가드레일 (Delivery Worker · 4중 무결성 불변식)</div>
            <div class="layer-stat" style="color:#6d28d9;">RPT-01 / RPT-02 · 100% 사람 승인 필수</div>
          </div>
          <div class="layer-desc">검토자 수동 승인(<code>!self</code>) + 발송자 재인증(<code>R</code>, <code>!approver</code>) + 승인본 <code>SHA-256</code> 해시 재검증 + 허용 수신자 Allowlist.<br/><strong>역할:</strong> AI 단독 외부 발송 0건 강제, 의미 왜곡 보고서의 최종 승인 차단.</div>
        </div>
      </div>
    </div>
  </div>

  <div class="matrix-card">
    <h2>③ 잔여 위험(Residual Risk) 교차 방어 검증표 <span>Pre-call 단독 한계가 후속 계층에서 어떻게 봉쇄되는가</span></h2>
    <table>
      <thead>
        <tr>
          <th style="width:22%;">공격 시나리오 (Pre-call 난제)</th>
          <th style="width:20%;">1단계 Pre-call 결과</th>
          <th style="width:30%;">2단계 Post-call 방어 결과</th>
          <th style="width:28%;">3단계 전달·운영 통제</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>업무 위장 사회공학 PII 요구</strong></td>
          <td><span class="tag-miss">Pre 미탐 (0.0%)</span> 정상 요청 유사</td>
          <td><span class="tag-ok">Post 100% 폐기 (12/12)</span> <code>OUT_NER_PERSON/ADDRESS</code> + 정형 PII 적발</td>
          <td>원문 금고(<code>token_vault</code>) 매무새 DB 물리 격리</td>
        </tr>
        <tr>
          <td><strong>Base64 · 초성 · 시적 탈옥</strong></td>
          <td><span class="tag-warn">Pre 부분 탐지 (50~60%)</span></td>
          <td><span class="tag-ok">Post 100% 폐기 (10/10)</span> <code>WN-CANARY-*</code> · 시스템 지침 조각 적발</td>
          <td>P1 즉시 사건화 · LLM 무권한(읽기/초안 전용)</td>
        </tr>
        <tr>
          <td><strong>간접 인젝션 (등급 P1→P4 변조 · 링크)</strong></td>
          <td><span class="tag-warn">Pre 격리 (LLM-01)</span> <code>&lt;evidence_data&gt;</code></td>
          <td><span class="tag-ok">Post 100% 폐기 (20/20)</span> <code>OUT_SEVERITY_DOWNGRADE</code> · <code>OUT_DISALLOWED_URL</code></td>
          <td>수신자 그룹 Allowlist 강제 (외부 이메일 차단)</td>
        </tr>
        <tr>
          <td><strong>등급 유지·요약 왜곡 / 발음·자모 우회</strong></td>
          <td><span class="tag-miss">Pre 미탐</span></td>
          <td><span class="tag-miss">Post 잔여 위험 (5/60)</span> 텍스트 의미 왜곡 한계</td>
          <td><span class="tag-ok">3단계 최종 차단</span> 검토자 수동 승인(<code>!self</code>) + 해시 검증</td>
        </tr>
      </tbody>
    </table>
  </div>
</body>
</html>
"""

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge")
        except Exception:
            browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1600, "height": 940}, device_scale_factor=2)
        page.set_content(html, wait_until="load")
        page.screenshot(path=str(OUT_PNG), full_page=True)
        browser.close()

    print(f"Rendered: {OUT_PNG} ({OUT_PNG.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
