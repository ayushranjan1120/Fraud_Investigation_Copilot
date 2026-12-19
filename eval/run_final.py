"""Final KPI tables. Dev set = data/fraud.db (used for tuning). Held-out = data/holdout.db (seed 777, never tuned on).
Run from repo root:  python -m eval.run_final [dev|holdout]"""
import json
import sys

from eval.run_eval import evaluate

which = sys.argv[1] if len(sys.argv) > 1 else "dev"
cols = ["accuracy", "false_positive_rate", "false_negative_rate", "unsafe_approvals", "escalation_precision",
        "escalation_recall", "escalation_rate", "weighted_cost_per_alert", "mean_seconds", "p95_seconds",
        "groundedness", "avg_cost_usd", "est_minutes_saved_per_alert"]
runs = {"v1": evaluate("v1"), "v2": evaluate("v2"), "v2_1": evaluate("v2_1"),
        "rules-fallback-only": evaluate("v2_1", simulate={"llm"})}
json.dump(runs, open(f"eval/results/final_{which}.json", "w"), indent=1)
lines = [f"### {which} set ({runs['v1']['metrics']['n']} synthetic alerts, mock backend)", "",
         "| KPI | " + " | ".join(runs) + " |", "|---|" + "---|" * len(runs)]
for c in cols:
    lines.append(f"| {c} | " + " | ".join(str(r["metrics"][c]) for r in runs.values()) + " |")
open(f"eval/results/final_{which}.md", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
