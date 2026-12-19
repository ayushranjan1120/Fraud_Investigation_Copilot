"""Hyperparameter sweeps. Each table is the evidence behind a chosen value in versions/*.yaml."""
import json
from eval.run_eval import evaluate

OUT = {}


def row(label, res):
    m = res["metrics"]
    return {"setting": label, "accuracy": m["accuracy"], "FP_rate": m["false_positive_rate"],
            "FN_rate": m["false_negative_rate"], "unsafe_approvals": m["unsafe_approvals"],
            "esc_rate": m["escalation_rate"], "esc_precision": m["escalation_precision"],
            "weighted_cost": m["weighted_cost_per_alert"], "mean_s": m["mean_seconds"],
            "degraded": m["degraded_rate"], "usd": m["avg_cost_usd"]}


def sweep(name, version, key_path, values, **kw):
    rows = []
    for v in values:
        d = {}
        cur = d
        for k in key_path[:-1]:
            cur = cur.setdefault(k, {})
        cur[key_path[-1]] = v
        rows.append(row(f"{'.'.join(key_path)}={v}", evaluate(version, cfg_override=d, **kw)))
    OUT[name] = rows
    print(f"\n## {name}")
    for r in rows:
        print("  ", r)


if __name__ == "__main__":
    sweep("v1_confidence_threshold", "v1", ["decision", "confidence_threshold"], [0.55, 0.60, 0.70, 0.80, 0.90])
    sweep("v2_approve_p_lte", "v2", ["decision", "approve_p_lte"], [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40])
    sweep("v2_decline_p_gte", "v2", ["decision", "decline_p_gte"], [0.50, 0.60, 0.70, 0.80, 0.90])
    sweep("v2_merchant_hard_decline", "v2", ["decision", "merchant_hard_decline"], [None, 0.60, 0.70, 0.80, 0.90])
    sweep("v2_max_steps", "v2", ["params", "max_steps"], [1, 2, 3, 6])
    sweep("v2_context_budget_chars", "v2", ["params", "context_budget_chars"], [400, 1500, 3000, 6000])
    # router: always-small vs always-large vs routed
    rows = []
    for label, kw in (("always-small (no cascade)", {"force_tier": "small", "cfg_override": {"router": {"cascade_if_confidence_lt": 0.0}}}),
                      ("always-large", {"force_tier": "large"}), ("routed+cascade", {})):
        rows.append(row(label, evaluate("v2_1", **kw)))
    OUT["router_policy"] = rows
    print("\n## router_policy")
    for r in rows:
        print("  ", r)
    json.dump(OUT, open("eval/results/sweeps.json", "w"), indent=1)
