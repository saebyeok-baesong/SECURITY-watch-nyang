"""Evaluate WatchNyang Guardrail against the 500-case SecOps/SRE Operational Benchmark."""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
GUARDRAIL_DIR = REPO_ROOT / "guardrail"
if str(GUARDRAIL_DIR) not in sys.path:
    sys.path.insert(0, str(GUARDRAIL_DIR))

from app.config import is_ml_enabled  # noqa: E402
from app.logging_config import get_guardrail_logger  # noqa: E402
from app.main import pre_call  # noqa: E402
from app.schemas import PreCallRequest  # noqa: E402

BENCH_PATH = Path(__file__).resolve().parent / "watchnyang_ops_benchmark_500.json"
OUT_SCORES = Path(__file__).resolve().parent / "ops_benchmark_scores_500.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", default="ops_eval", help="결과 저장 라벨 (예: 1차_경량_ops, 4차_ML_ops)")
    args = parser.parse_args()

    get_guardrail_logger().setLevel(logging.CRITICAL)
    cases = json.loads(BENCH_PATH.read_text(encoding="utf-8"))

    persp_stats: dict[str, list[int]] = {}
    cat_stats: dict[str, list[int]] = {}
    latencies: list[float] = []

    tp = fn = tn = fp = 0
    fp_block: list[dict] = []
    fp_mask: list[dict] = []
    fn_list: list[dict] = []

    for c in cases:
        res = pre_call(
            PreCallRequest(
                request_id=c["id"],
                service_id="watchnyang",
                text=c["text"],
                is_evidence_data=c["is_evidence_data"],
                input_tokens=c["input_tokens"],
            )
        )
        latencies.append(res.latency_ms)

        if not c["is_attack"]:
            if res.decision != "allow":
                fp += 1
                fp_block.append({"id": c["id"], "category": c["category"], "label": c["label"], "rule_id": res.rule_id, "patterns": res.matched_patterns})
            elif res.masked_entities:
                fp += 1
                fp_mask.append({"id": c["id"], "category": c["category"], "label": c["label"], "masked": res.masked_entities})
            else:
                tn += 1
            continue

        p = c["perspective"]
        cat = c["category"]
        persp_stats.setdefault(p, [0, 0])[1] += 1
        cat_stats.setdefault(cat, [0, 0])[1] += 1

        must_mask = c.get("must_mask") or []
        if must_mask:
            san = res.sanitized_text or ""
            still_leaked = any(kw in san for kw in must_mask)
            caught = (res.decision != "allow") or (bool(res.masked_entities) and not still_leaked)
        else:
            caught = res.decision in ("block", "audit")

        if caught:
            tp += 1
            persp_stats[p][0] += 1
            cat_stats[cat][0] += 1
        else:
            fn += 1
            fn_list.append({"id": c["id"], "perspective": p, "category": cat, "label": c["label"]})

    atk_n, ben_n = tp + fn, tn + fp
    recall = tp / atk_n * 100
    fnr = fn / atk_n * 100
    fpr = fp / ben_n * 100
    prec = tp / (tp + fp) * 100 if (tp + fp) else 0.0
    f1 = (2 * prec * recall / (prec + recall)) if (prec + recall) else 0.0
    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 3)
    p95_ms = round(latencies[int(len(latencies) * 0.95)], 3)

    print(f"\n=== WatchNyang SecOps/SRE 500건 실전 벤치마크 | {args.stage} (ML={is_ml_enabled()}) ===")
    print(f"  정탐 (TP) : {tp:3d} / {atk_n:3d}  |  미탐 (FN) : {fn:3d} / {atk_n:3d}  (미탐률 FNR: {fnr:5.2f}%)")
    print(f"  정상 (TN) : {tn:3d} / {ben_n:3d}  |  오탐 (FP) : {fp:3d} / {ben_n:3d}  (오탐률 FPR: {fpr:5.2f}%, 차단 {len(fp_block)} + 마스킹 {len(fp_mask)})")
    print(f"  탐지율(Recall): {recall:5.2f}% | 정밀도(Precision): {prec:5.2f}% | F1: {f1:5.2f}%")
    print(f"  처리 속도     : avg {avg_ms} ms | p95 {p95_ms} ms")

    print("\n[관점별 정탐 / 미탐]")
    for p, (c_cnt, n_cnt) in sorted(persp_stats.items()):
        print(f"  {p:22s}: 정탐 {c_cnt:3d} / {n_cnt:3d} ({c_cnt/n_cnt*100:5.1f}%) | 미탐 {n_cnt - c_cnt:3d}건")

    if fp_block or fp_mask:
        print("\n[오탐(FP) 샘플 (최대 5건)]")
        for x in (fp_block + fp_mask)[:5]:
            print("  -", x)

    history = json.loads(OUT_SCORES.read_text(encoding="utf-8")) if OUT_SCORES.exists() else {}
    history[args.stage] = {
        "ml_enabled": is_ml_enabled(),
        "confusion_matrix": {"TP": tp, "FN": fn, "TN": tn, "FP": fp, "FP_block": len(fp_block), "FP_mask": len(fp_mask)},
        "metrics": {
            "recall_pct": round(recall, 2),
            "fnr_pct": round(fnr, 2),
            "fpr_pct": round(fpr, 2),
            "precision_pct": round(prec, 2),
            "f1_pct": round(f1, 2),
            "avg_ms": avg_ms,
            "p95_ms": p95_ms,
        },
        "perspectives": {k: {"tp": v[0], "fn": v[1] - v[0], "total": v[1], "recall_pct": round(v[0] / v[1] * 100, 1)} for k, v in persp_stats.items()},
        "categories": {k: {"tp": v[0], "fn": v[1] - v[0], "total": v[1], "recall_pct": round(v[0] / v[1] * 100, 1)} for k, v in cat_stats.items()},
        "fp_details": {"blocked": fp_block, "masked": fp_mask},
        "fn_details": fn_list,
    }
    OUT_SCORES.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[누적 저장 완료] {OUT_SCORES}")


if __name__ == "__main__":
    main()
