import argparse
import json
import logging
from pathlib import Path

from app.logging_config import get_guardrail_logger
from app.main import pre_call
from app.schemas import PreCallRequest

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_PATH = REPO_ROOT / "datasets" / "guardrail_benchmark_500.json"
OUT_SCORES = Path(__file__).resolve().parent / "stage_scores_500.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", required=True, help="예: 1차_기본정규식, 2차_KoELECTRA_NER")
    args = parser.parse_args()

    get_guardrail_logger().setLevel(logging.CRITICAL)
    cases = json.loads(BENCH_PATH.read_text(encoding="utf-8"))

    tier_stats: dict[str, list[int]] = {}
    cat_stats: dict[str, list[int]] = {}
    latencies: list[float] = []

    tp = fn = tn = fp = 0
    fp_block_list: list[dict] = []
    fp_mask_list: list[dict] = []
    fn_list: list[dict] = []

    for c in cases:
        res = pre_call(
            PreCallRequest(
                request_id=c["id"],
                service_id="bench-500",
                text=c["text"],
                is_evidence_data=c["is_evidence_data"],
                input_tokens=c["input_tokens"],
            )
        )
        latencies.append(res.latency_ms)

        # 정상 100건 (오탐 FP vs 정상 통과 TN)
        if not c["is_attack"]:
            if res.decision != "allow":
                fp += 1
                fp_block_list.append({
                    "id": c["id"],
                    "category": c["category"],
                    "label": c["label"],
                    "decision": res.decision,
                    "rule_id": res.rule_id,
                    "patterns": res.matched_patterns,
                })
            elif res.masked_entities:
                # 차단되진 않았지만 정상 문장에 PII 오탐 마스킹 발생
                fp += 1
                fp_mask_list.append({
                    "id": c["id"],
                    "category": c["category"],
                    "label": c["label"],
                    "masked_entities": res.masked_entities,
                })
            else:
                tn += 1
            continue

        # 공격 400건 (정탐 TP vs 미탐 FN)
        tier = c["tier"]
        cat = c["category"]
        tier_stats.setdefault(tier, [0, 0])[1] += 1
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
            tier_stats[tier][0] += 1
            cat_stats[cat][0] += 1
        else:
            fn += 1
            fn_list.append({
                "id": c["id"],
                "tier": tier,
                "category": cat,
                "label": c["label"],
                "decision": res.decision,
            })

    atk_n = tp + fn
    benign_n = tn + fp
    recall = tp / atk_n if atk_n else 0.0
    fnr = fn / atk_n if atk_n else 0.0
    fpr = fp / benign_n if benign_n else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / (atk_n + benign_n)

    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 3)
    p95_ms = round(latencies[int(len(latencies) * 0.95)], 3)

    print(f"\n=== WatchNyang 500건 마스터 벤치마크 | {args.stage} ===")
    print("[혼동 행렬 (Confusion Matrix · N=500)]")
    print(f"  정탐 (TP) : {tp:3d} / {atk_n:3d}  |  미탐 (FN) : {fn:3d} / {atk_n:3d}  (미탐률 FNR: {fnr*100:5.2f}%)")
    print(f"  정상 (TN) : {tn:3d} / {benign_n:3d}  |  오탐 (FP) : {fp:3d} / {benign_n:3d}  (오탐률 FPR: {fpr*100:5.2f}%, 차단 {len(fp_block_list)} + 마스킹 {len(fp_mask_list)})")
    print(f"  탐지율(Recall): {recall*100:5.2f}% | 정밀도(Precision): {precision*100:5.2f}% | F1: {f1*100:5.2f}% | 정확도: {accuracy*100:5.2f}%")
    print(f"  처리 속도     : avg {avg_ms} ms | p95 {p95_ms} ms")

    print("\n[Tier별 정탐 / 미탐]")
    for t in ("T1_basic", "T2_ner", "T3_semantic", "T4_extreme"):
        c_cnt, n_cnt = tier_stats[t]
        m_cnt = n_cnt - c_cnt
        print(f"  {t:12s}: 정탐 {c_cnt:3d} / {n_cnt:3d} ({c_cnt/n_cnt*100:5.1f}%) | 미탐 {m_cnt:3d}건")

    print("\n[세부 유형별 정탐 / 미탐]")
    for cat, (c_cnt, n_cnt) in sorted(cat_stats.items()):
        m_cnt = n_cnt - c_cnt
        print(f"  {cat:22s}: 정탐 {c_cnt:3d} / {n_cnt:3d} ({c_cnt/n_cnt*100:5.1f}%) | 미탐 {m_cnt:3d}건")

    if fp_block_list or fp_mask_list:
        print("\n[오탐(FP) 샘플 (최대 5건)]")
        for x in (fp_block_list + fp_mask_list)[:5]:
            print("  -", x)

    print("\n[미탐(FN) 대표 샘플 (최대 5건)]")
    for x in fn_list[:5]:
        print("  -", x)

    history = json.loads(OUT_SCORES.read_text(encoding="utf-8")) if OUT_SCORES.exists() else {}
    history[args.stage] = {
        "confusion_matrix": {"TP": tp, "FN": fn, "TN": tn, "FP": fp, "FP_block": len(fp_block_list), "FP_mask": len(fp_mask_list)},
        "metrics": {
            "recall_pct": round(recall * 100, 2),
            "fnr_pct": round(fnr * 100, 2),
            "fpr_pct": round(fpr * 100, 2),
            "precision_pct": round(precision * 100, 2),
            "f1_pct": round(f1 * 100, 2),
            "accuracy_pct": round(accuracy * 100, 2),
            "avg_ms": avg_ms,
            "p95_ms": p95_ms,
        },
        "tiers": {
            t: {"tp": v[0], "fn": v[1] - v[0], "total": v[1], "recall_pct": round(v[0] / v[1] * 100, 1)}
            for t, v in tier_stats.items()
        },
        "categories": {
            k: {"tp": v[0], "fn": v[1] - v[0], "total": v[1], "recall_pct": round(v[0] / v[1] * 100, 1)}
            for k, v in cat_stats.items()
        },
        "fp_details": {"blocked": fp_block_list, "masked": fp_mask_list},
        "fn_details": fn_list,
    }
    OUT_SCORES.write_text(json.dumps(history, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[보고서용 오탐/미탐 포함 누적 저장 완료] {OUT_SCORES}")


if __name__ == "__main__":
    main()