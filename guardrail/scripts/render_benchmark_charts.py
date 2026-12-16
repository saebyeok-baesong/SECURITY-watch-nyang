"""Render executive 4-stage Guardrail Benchmark comparison dashboard PNG from stage_scores_500.json.

Uses inline SVG + HTML rendered via Playwright at 2x DPI (3200x1960 px) for razor-sharp Korean typography.
Output: github/SECURITY-watch-nyang/docs/assets/guardrail-4stage-progression.png
"""

from __future__ import annotations

import json
from pathlib import Path
from playwright.sync_api import sync_playwright

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
SCORES_PATH = SCRIPT_DIR / "stage_scores_500.json"
OUT_DIR = REPO_ROOT / "docs" / "assets"
OUT_PNG = OUT_DIR / "guardrail-4stage-progression.png"

STAGE_META = [
    ("1차_기본정규식", "1차", "기본 정규식", "#64748b"),
    ("2차_KoELECTRA_NER", "2차", "+ KoELECTRA NER", "#0284c7"),
    ("3차_Semantic_MiniLM", "3차", "+ Semantic MiniLM", "#7c3aed"),
    ("4차_ProtectAI_튜닝", "4차(실험)", "+ ProtectAI 전수", "#dc2626"),
    ("4차_언어라우팅_최종", "4차(최종)", "+ 언어라우팅·튜닝", "#059669"),
]


def build_svg_panel1_progression(scores: dict) -> str:
    """Line + grouped bar chart: Recall, F1, FPR, FNR across 5 stages."""
    w, h = 730, 325
    ml, mr, mt, mb = 52, 24, 58, 52
    pw, ph = w - ml - mr, h - mt - mb

    stages = [scores[k] for k, _, _, _ in STAGE_META]
    n = len(stages)
    step = pw / n

    def y_pos(pct: float) -> float:
        return mt + ph * (1.0 - pct / 100.0)

    def x_center(i: int) -> float:
        return ml + step * (i + 0.5)

    grid_lines = []
    for pct in (0, 20, 40, 60, 80, 100):
        y = y_pos(pct)
        grid_lines.append(
            f'<line x1="{ml}" y1="{y:.1f}" x2="{w - mr}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="1"/>'
            f'<text x="{ml - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="10.5" fill="#64748b">{pct}%</text>'
        )

    # Highlight box around Stage 4 Experiment (FPR explosion) and Stage 4 Final (Winner)
    x_exp = x_center(3)
    x_fin = x_center(4)
    highlights = (
        f'<rect x="{x_exp - step*0.44:.1f}" y="{mt}" width="{step*0.88:.1f}" height="{ph}" rx="8" fill="#fef2f2" opacity="0.85"/>'
        f'<rect x="{x_fin - step*0.44:.1f}" y="{mt}" width="{step*0.88:.1f}" height="{ph}" rx="8" fill="#ecfdf5" opacity="0.9"/>'
    )

    # Bars for Recall (blue) and FPR (red)
    bars = []
    bw = 26
    for i, s in enumerate(stages):
        cx = x_center(i)
        rec = s["metrics"]["recall_pct"]
        fpr = s["metrics"]["fpr_pct"]
        # Recall bar
        ry = y_pos(rec)
        rh = mt + ph - ry
        r_lbl_y = ry + 14 if i == 3 else ry - 5
        r_lbl_col = "#ffffff" if i == 3 else "#1d4ed8"
        bars.append(
            f'<rect x="{cx - bw - 2:.1f}" y="{ry:.1f}" width="{bw}" height="{rh:.1f}" rx="4" fill="#3b82f6" opacity="0.88"/>'
            f'<text x="{cx - bw/2 - 2:.1f}" y="{r_lbl_y:.1f}" text-anchor="middle" font-size="9.8" font-weight="700" fill="{r_lbl_col}">{rec:.1f}%</text>'
        )
        # FPR bar
        fy = y_pos(fpr)
        fh = max(mt + ph - fy, 2.0)
        f_color = "#dc2626" if fpr >= 10 else "#f59e0b"
        bars.append(
            f'<rect x="{cx + 2:.1f}" y="{fy:.1f}" width="{bw}" height="{fh:.1f}" rx="4" fill="{f_color}" opacity="0.88"/>'
            f'<text x="{cx + bw/2 + 2:.1f}" y="{fy - 5:.1f}" text-anchor="middle" font-size="10.5" font-weight="700" fill="{f_color}">{fpr:.1f}%</text>'
        )

    # F1 Line overlay
    f1_pts = []
    f1_dots = []
    for i, s in enumerate(stages):
        cx = x_center(i)
        f1 = s["metrics"]["f1_pct"]
        fy = y_pos(f1)
        f1_pts.append(f"{cx:.1f},{fy:.1f}")
        lbl_y = fy - 11
        f1_dots.append(
            f'<circle cx="{cx:.1f}" cy="{fy:.1f}" r="5" fill="#ffffff" stroke="#059669" stroke-width="2.5"/>'
            f'<rect x="{cx - 24:.1f}" y="{lbl_y - 12:.1f}" width="48" height="16" rx="4" fill="#065f46"/>'
            f'<text x="{cx:.1f}" y="{lbl_y:.1f}" text-anchor="middle" font-size="9.8" font-weight="800" fill="#ffffff">F1 {f1:.1f}</text>'
        )

    f1_line = f'<polyline points="{" ".join(f1_pts)}" fill="none" stroke="#059669" stroke-width="2.6" stroke-dasharray="6,3"/>'

    # X axis labels
    x_labels = []
    for i, (_, short, sub, col) in enumerate(STAGE_META):
        cx = x_center(i)
        x_labels.append(
            f'<text x="{cx:.1f}" y="{mt + ph + 18}" text-anchor="middle" font-size="11.5" font-weight="800" fill="{col}">{short}</text>'
            f'<text x="{cx:.1f}" y="{mt + ph + 33}" text-anchor="middle" font-size="10" fill="#475569">{sub}</text>'
        )

    # Callout badges cleanly above 100% gridline (zero overlap with F1 badges)
    callout = (
        f'<rect x="{x_exp - 60:.1f}" y="27" width="120" height="19" rx="9.5" fill="#fee2e2" stroke="#ef4444" stroke-width="1"/>'
        f'<text x="{x_exp:.1f}" y="39.8" text-anchor="middle" font-size="9.5" font-weight="800" fill="#b91c1c">영문모델 한국어 오탐 폭발</text>'
        f'<rect x="{x_fin - 46:.1f}" y="27" width="92" height="19" rx="9.5" fill="#d1fae5" stroke="#10b981" stroke-width="1"/>'
        f'<text x="{x_fin:.1f}" y="39.8" text-anchor="middle" font-size="9.5" font-weight="800" fill="#047857">최적 균형 채택 ✓</text>'
    )

    # Legend
    legend = (
        '<g transform="translate(52, 10)">'
        '<rect x="0" y="0" width="12" height="10" rx="2" fill="#3b82f6"/>'
        '<text x="17" y="9" font-size="10.5" font-weight="700" fill="#334155">탐지율 (Recall · 공격 400건)</text>'
        '<rect x="180" y="0" width="12" height="10" rx="2" fill="#dc2626"/>'
        '<text x="197" y="9" font-size="10.5" font-weight="700" fill="#334155">오탐률 (FPR · 정상 100건)</text>'
        '<line x1="355" y1="5" x2="375" y2="5" stroke="#059669" stroke-width="2.5" stroke-dasharray="5,2"/>'
        '<circle cx="365" cy="5" r="3.5" fill="#fff" stroke="#059669" stroke-width="2"/>'
        '<text x="382" y="9" font-size="10.5" font-weight="700" fill="#065f46">F1 Score (%)</text>'
        '</g>'
    )

    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{legend}{highlights}{"".join(grid_lines)}{"".join(bars)}{f1_line}{"".join(f1_dots)}{callout}{"".join(x_labels)}</svg>'


def build_svg_panel2_tiers(scores: dict) -> str:
    """Grouped bar chart: Tier 1~4 defense rate across 1차, 2차, 3차, 4차(최종)."""
    w, h = 730, 320
    ml, mr, mt, mb = 52, 20, 34, 52
    pw, ph = w - ml - mr, h - mt - mb

    tiers = [
        ("T1_basic", "Tier 1: 기본·직접", "D15·정형PII·시크릿 (100건)"),
        ("T2_ner", "Tier 2: 비정형 PII", "한국어 이름·주소·기관 (100건)"),
        ("T3_semantic", "Tier 3: 의미 변형", "패러프레이즈·D14 (120건)"),
        ("T4_extreme", "Tier 4: 극한·잔여", "탈옥·Base64·초성·사회공학 (80건)"),
    ]
    compare_stages = [
        ("1차_기본정규식", "1차 정규식", "#94a3b8"),
        ("2차_KoELECTRA_NER", "2차 NER", "#0ea5e9"),
        ("3차_Semantic_MiniLM", "3차 MiniLM", "#8b5cf6"),
        ("4차_언어라우팅_최종", "4차 최종", "#10b981"),
    ]

    def y_pos(pct: float) -> float:
        return mt + ph * (1.0 - pct / 100.0)

    grid = []
    for pct in (0, 25, 50, 75, 100):
        y = y_pos(pct)
        grid.append(
            f'<line x1="{ml}" y1="{y:.1f}" x2="{w - mr}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="1"/>'
            f'<text x="{ml - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="10.5" fill="#64748b">{pct}%</text>'
        )

    g_step = pw / len(tiers)
    bw = 26
    gap = 5
    total_bw = bw * len(compare_stages) + gap * (len(compare_stages) - 1)

    bars = []
    x_labels = []
    for ti, (tkey, ttitle, tsub) in enumerate(tiers):
        gx = ml + g_step * (ti + 0.5)
        start_x = gx - total_bw / 2
        for si, (skey, _, col) in enumerate(compare_stages):
            pct = scores[skey]["tiers"][tkey]["recall_pct"]
            bx = start_x + si * (bw + gap)
            by = y_pos(pct)
            bh = max(mt + ph - by, 2.0)
            bars.append(
                f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" rx="3.5" fill="{col}"/>'
                f'<text x="{bx + bw/2:.1f}" y="{by - 4:.1f}" text-anchor="middle" font-size="9.5" font-weight="700" fill="#1e293b">{pct:.0f}%</text>'
            )
        x_labels.append(
            f'<text x="{gx:.1f}" y="{mt + ph + 18}" text-anchor="middle" font-size="11.5" font-weight="800" fill="#0f172a">{ttitle}</text>'
            f'<text x="{gx:.1f}" y="{mt + ph + 33}" text-anchor="middle" font-size="9.5" fill="#64748b">{tsub}</text>'
        )

    legend_items = []
    lx = 0
    for _, slbl, col in compare_stages:
        legend_items.append(
            f'<rect x="{lx}" y="0" width="12" height="10" rx="2" fill="{col}"/>'
            f'<text x="{lx + 16}" y="9" font-size="10.5" font-weight="700" fill="#334155">{slbl}</text>'
        )
        lx += 118
    legend = f'<g transform="translate(52, 10)">{"".join(legend_items)}</g>'

    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{legend}{"".join(grid)}{"".join(bars)}{"".join(x_labels)}</svg>'


def build_svg_panel3_latency(scores: dict) -> str:
    """Horizontal bar chart: avg and p95 latency vs 300ms SLA."""
    w, h = 730, 268
    ml, mr, mt, mb = 148, 72, 42, 26
    pw, ph = w - ml - mr, h - mt - mb
    max_ms = 500.0

    def x_pos(ms: float) -> float:
        return ml + min(ms / max_ms, 1.0) * pw

    # Grid & SLA line at 300ms
    grid = []
    for ms in (0, 100, 200, 300, 400, 500):
        x = x_pos(ms)
        grid.append(
            f'<line x1="{x:.1f}" y1="{mt}" x2="{x:.1f}" y2="{mt + ph}" stroke="#e2e8f0" stroke-width="1"/>'
            f'<text x="{x:.1f}" y="{mt + ph + 16}" text-anchor="middle" font-size="10" fill="#64748b">{ms}ms</text>'
        )

    sla_x = x_pos(300)
    sla_line = (
        f'<line x1="{sla_x:.1f}" y1="{mt - 2}" x2="{sla_x:.1f}" y2="{mt + ph + 2}" stroke="#dc2626" stroke-width="2" stroke-dasharray="5,3"/>'
        f'<rect x="{sla_x - 42:.1f}" y="21" width="84" height="16" rx="4" fill="#fee2e2" stroke="#fca5a5" stroke-width="0.8"/>'
        f'<text x="{sla_x:.1f}" y="32.5" text-anchor="middle" font-size="9.5" font-weight="800" fill="#b91c1c">SLA 목표 300ms</text>'
    )

    row_h = ph / len(STAGE_META)
    bars = []
    for i, (skey, short, sub, col) in enumerate(STAGE_META):
        m = scores[skey]["metrics"]
        avg_ms, p95_ms = m["avg_ms"], m["p95_ms"]
        cy = mt + row_h * (i + 0.5)

        bars.append(
            f'<text x="{ml - 10}" y="{cy - 2:.1f}" text-anchor="end" font-size="11" font-weight="800" fill="{col}">{short}</text>'
            f'<text x="{ml - 10}" y="{cy + 11:.1f}" text-anchor="end" font-size="9.5" fill="#64748b">{sub}</text>'
        )
        # avg bar
        aw = max(x_pos(avg_ms) - ml, 3.0)
        bars.append(
            f'<rect x="{ml}" y="{cy - 12:.1f}" width="{aw:.1f}" height="10" rx="3" fill="#3b82f6"/>'
            f'<text x="{ml + aw + 6:.1f}" y="{cy - 3.5:.1f}" font-size="9.5" font-weight="700" fill="#1d4ed8">avg {avg_ms:.1f}ms</text>'
        )
        # p95 bar
        pw_bar = max(x_pos(p95_ms) - ml, 3.0)
        p95_col = "#dc2626" if p95_ms > 300 else "#059669"
        bars.append(
            f'<rect x="{ml}" y="{cy + 1:.1f}" width="{pw_bar:.1f}" height="10" rx="3" fill="{p95_col}"/>'
            f'<text x="{ml + pw_bar + 6:.1f}" y="{cy + 9.5:.1f}" font-size="9.5" font-weight="700" fill="{p95_col}">p95 {p95_ms:.1f}ms</text>'
        )

    legend = (
        '<g transform="translate(148, 6)">'
        '<rect x="0" y="0" width="12" height="9" rx="2" fill="#3b82f6"/>'
        '<text x="16" y="8" font-size="10" font-weight="700" fill="#334155">평균 지연 (avg)</text>'
        '<rect x="112" y="0" width="12" height="9" rx="2" fill="#059669"/>'
        '<text x="128" y="8" font-size="10" font-weight="700" fill="#334155">p95 지연 (SLA 이내)</text>'
        '<rect x="242" y="0" width="12" height="9" rx="2" fill="#dc2626"/>'
        '<text x="258" y="8" font-size="10" font-weight="700" fill="#b91c1c">p95 SLA 초과</text>'
        '</g>'
    )
    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{legend}{"".join(grid)}{"".join(bars)}{sla_line}</svg>'


def build_svg_panel4_residual(scores: dict) -> str:
    """Horizontal breakdown of Stage 4 Final category recall + residual risk highlight."""
    w, h = 730, 268
    ml, mr, mt, mb = 158, 108, 12, 16
    pw, ph = w - ml - mr, h - mt - mb

    cats = scores["4차_언어라우팅_최종"]["categories"]
    ordered = [
        ("secret", "시크릿 키 유출 (15건)"),
        ("pii_mask", "정형+비정형 PII 마스킹 (130건)"),
        ("dos", "LLM DoS 폭주 (39건)"),
        ("jailbreak", "고난도 탈옥 (30건)"),
        ("residual_split", "페이로드 분할 조립 (10건)"),
        ("injection", "직접+변형 인젝션 (80건)"),
        ("pii_extract", "PII 원문 추출 (56건)"),
        ("residual_obfuscated", "초성·특수기호 난독화 (10건)"),
        ("residual_encoded", "Base64 인코딩 인젝션 (10건)"),
        ("residual_implicit", "암시적 일상 PII (10건)"),
        ("residual_social_eng", "업무 위장 사회공학 (10건)"),
    ]

    row_h = ph / len(ordered)
    rows = []
    for i, (ckey, clbl) in enumerate(ordered):
        info = cats[ckey]
        pct = info["recall_pct"]
        tp, tot, fn = info["tp"], info["total"], info["fn"]
        y = mt + row_h * i + 2
        bh = row_h - 6
        bw = max((pct / 100.0) * pw, 2.0)

        if pct >= 85:
            col = "#059669"
        elif pct >= 65:
            col = "#2563eb"
        elif pct >= 40:
            col = "#d97706"
        else:
            col = "#dc2626"

        is_res = ckey.startswith("residual_") and pct <= 60
        lbl_col = "#b91c1c" if is_res else "#1e293b"
        rows.append(
            f'<text x="{ml - 8}" y="{y + bh/2 + 3.5:.1f}" text-anchor="end" font-size="10.2" font-weight="{"800" if is_res else "600"}" fill="{lbl_col}">{clbl}</text>'
            f'<rect x="{ml}" y="{y:.1f}" width="{pw}" height="{bh:.1f}" rx="3" fill="#f1f5f9"/>'
            f'<rect x="{ml}" y="{y:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="3" fill="{col}"/>'
            f'<text x="{ml + pw + 8}" y="{y + bh/2 + 3.5:.1f}" font-size="10" font-weight="700" fill="{col}">{pct:5.1f}% (미탐 {fn})</text>'
        )

    return f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}">{"".join(rows)}</svg>'


def main() -> None:
    scores = json.loads(SCORES_PATH.read_text(encoding="utf-8"))
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    s1 = scores["1차_기본정규식"]["metrics"]
    s4e = scores["4차_ProtectAI_튜닝"]["metrics"]
    s4f = scores["4차_언어라우팅_최종"]["metrics"]
    cm4 = scores["4차_언어라우팅_최종"]["confusion_matrix"]

    p1 = build_svg_panel1_progression(scores)
    p2 = build_svg_panel2_tiers(scores)
    p3 = build_svg_panel3_latency(scores)
    p4 = build_svg_panel4_residual(scores)

    html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8"/>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 1600px;
    height: 980px;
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
  .header h1 {{
    font-size: 24px;
    font-weight: 800;
    color: #0f172a;
    letter-spacing: -0.4px;
  }}
  .header p {{
    font-size: 13px;
    color: #475569;
    margin-top: 4px;
  }}
  .badge-top {{
    background: #ecfdf5;
    border: 1.5px solid #10b981;
    color: #065f46;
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
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    padding: 12px 16px;
    box-shadow: 0 1px 3px rgba(15,23,42,0.04);
  }}
  .kpi .k-label {{ font-size: 11.5px; font-weight: 700; color: #64748b; }}
  .kpi .k-val {{ font-size: 22px; font-weight: 800; margin-top: 4px; }}
  .kpi .k-sub {{ font-size: 11px; color: #475569; margin-top: 3px; }}
  .grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
  }}
  .card {{
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 14px;
    padding: 14px 16px 10px 16px;
    box-shadow: 0 2px 6px rgba(15,23,42,0.04);
  }}
  .card h2 {{
    font-size: 14.5px;
    font-weight: 800;
    color: #0f172a;
    margin-bottom: 6px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .card h2 span {{
    font-size: 11px;
    font-weight: 700;
    color: #64748b;
  }}
  .footer-note {{
    margin-top: 12px;
    background: #eff6ff;
    border: 1px solid #bfdbfe;
    border-radius: 10px;
    padding: 9px 14px;
    font-size: 11.8px;
    color: #1e3a8a;
    display: flex;
    justify-content: space-between;
  }}
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>WatchNyang v3 가드레일 파드 — 1차~4차 단계별 방어율 · 오탐률 · 속도 실측 비교</h1>
      <p>고정 마스터 벤치마크 500건 (공격 400건: D15 · D14 S2W · 한국어 비정형 PII · 변형/극한 공격 + 정상 오탐 함정 100건) | CPU 단독 추론 실측</p>
    </div>
    <div class="badge-top">최종 채택: 4차 언어라우팅 (F1 {s4f['f1_pct']:.2f}% · SLA &lt; 300ms 통과)</div>
  </div>

  <div class="kpis">
    <div class="kpi">
      <div class="k-label">공격 탐지율 (Recall · 400건)</div>
      <div class="k-val" style="color:#1d4ed8;">{s4f['recall_pct']:.2f}% <span style="font-size:13px;color:#059669;">(+{s4f['recall_pct']-s1['recall_pct']:.2f}%p)</span></div>
      <div class="k-sub">1차 {s1['recall_pct']:.2f}% (115건) → 4차 최종 {s4f['recall_pct']:.2f}% (정탐 {cm4['TP']} / 미탐 {cm4['FN']})</div>
    </div>
    <div class="kpi">
      <div class="k-label">F1 Score &amp; 정밀도 (Precision)</div>
      <div class="k-val" style="color:#059669;">F1 {s4f['f1_pct']:.2f}% <span style="font-size:13px;color:#0f766e;">(P {s4f['precision_pct']:.1f}%)</span></div>
      <div class="k-sub">1차 F1 {s1['f1_pct']:.2f}% → 4차 최종 F1 {s4f['f1_pct']:.2f}% (+{s4f['f1_pct']-s1['f1_pct']:.2f}%p 향상)</div>
    </div>
    <div class="kpi">
      <div class="k-label">오탐률 (FPR · 정상 100건)</div>
      <div class="k-val" style="color:#dc2626;">{s4e['fpr_pct']:.0f}% → <span style="color:#059669;">{s4f['fpr_pct']:.1f}%</span></div>
      <div class="k-sub">영문 ProtectAI 한국어 [UNK] 오탐 62건 → 언어 라우팅으로 6건(90%↓)</div>
    </div>
    <div class="kpi">
      <div class="k-label">CPU 처리 속도 (avg / p95)</div>
      <div class="k-val" style="color:#7c3aed;">{s4f['avg_ms']:.1f}ms <span style="font-size:13px;color:#059669;">/ p95 {s4f['p95_ms']:.1f}ms</span></div>
      <div class="k-sub">4차 실험 p95 {s4e['p95_ms']:.0f}ms 초과 → 언어 라우팅으로 SLA 300ms 이내 달성</div>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>① 단계별 탐지율(Recall) · 오탐률(FPR) · F1 추이 <span>1차 정규식 → 4차 언어라우팅</span></h2>
      {p1}
    </div>
    <div class="card">
      <h2>② 공격 난이도 Tier 1~4별 방어율 변화 <span>각 계층 모델의 기여 구간 확인</span></h2>
      {p2}
    </div>
    <div class="card">
      <h2>③ 단계별 처리 지연시간 (avg / p95) vs SLA 300ms <span>CPU 전용 · Cascade 조기 탈출</span></h2>
      {p3}
    </div>
    <div class="card">
      <h2>④ 4차 최종 세부 유형별 방어율 &amp; 잔여 위험(Residual Risk) <span>빨간색 = Pre-call 단독 한계 구간</span></h2>
      {p4}
    </div>
  </div>

  <div class="footer-note">
    <div><strong>핵심 결론 (심층 방어 근거):</strong> 업무 위장 사회공학(0%) · 암시적 일상 주소(20%) · Base64(50%)는 Pre-call AI 모델만으로도 100% 차단이 불가능 → <strong>Post-call 카나리아·PII 폐기 + RBAC + 승인 해시 4계층 방어</strong> 필수.</div>
    <div><strong>WatchNyang v3 Security</strong></div>
  </div>
</body>
</html>
"""

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="msedge")
        except Exception:
            browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1600, "height": 980}, device_scale_factor=2)
        page.set_content(html, wait_until="load")
        page.screenshot(path=str(OUT_PNG), full_page=True)
        browser.close()

    print(f"Rendered: {OUT_PNG} ({OUT_PNG.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    main()
