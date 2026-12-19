"""Evaluation harness: runs every labelled synthetic alert through a version and reports KPIs.

Usage: python -m eval.run_eval --version v2 [--provider mock|anthropic] [--limit N] [--out eval/results/x.json]
"""
import argparse
import json
import sqlite3
import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from copilot import tools
from copilot.agent import run_alert
from data.generate import FRAUD_DB

# cost of (label, action) in "analyst-minute equivalents"; false approvals are the expensive error
COST = {("approve", "approve"): 0, ("approve", "escalate"): 0.3, ("approve", "decline"): 1.0,
        ("decline", "decline"): 0, ("decline", "escalate"): 0.3, ("decline", "approve"): 5.0,
        ("escalate", "escalate"): 0, ("escalate", "approve"): 3.0, ("escalate", "decline"): 1.5}
MANUAL_MIN = 12.0       # ASSUMPTION: manual investigation time per alert today
REVIEW_MIN = {"approve": 1.0, "decline": 1.0, "escalate": 4.0}  # ASSUMPTION: analyst time reading a brief


def labels():
    c = sqlite3.connect(f"file:{FRAUD_DB}?mode=ro", uri=True)
    rows = c.execute("SELECT alert_id,label,scenario FROM alert_labels ORDER BY alert_id").fetchall()
    c.close()
    return rows


def metrics(rows, briefs):
    n = len(rows)
    acts = [b["action"] for b in briefs]
    labs = [r[1] for r in rows]
    acc = sum(a == l for a, l in zip(acts, labs)) / n
    n_app = labs.count("approve"); n_dec = labs.count("decline")
    fp = sum(l == "approve" and a == "decline" for a, l in zip(acts, labs))
    fn = sum(l == "decline" and a == "approve" for a, l in zip(acts, labs))
    unsafe = sum(l in ("decline", "escalate") and a == "approve" for a, l in zip(acts, labs))
    esc = [(a, l) for a, l in zip(acts, labs) if a == "escalate"]
    esc_prec = sum(l == "escalate" for _, l in esc) / len(esc) if esc else None
    esc_rec = sum(a == "escalate" for a, l in zip(acts, labs) if l == "escalate") / max(1, labs.count("escalate"))
    secs = [b["seconds"] for b in briefs]
    cost = sum(COST[(l, a)] for a, l in zip(acts, labs)) / n
    ok = sum(len(b.get("reasons", [])) for b in briefs)
    bad = sum(len(b.get("ungrounded_dropped", [])) for b in briefs)
    review = statistics.mean(REVIEW_MIN[a] for a in acts)
    return {
        "n": n, "accuracy": round(acc, 3),
        "false_positive_rate": round(fp / max(1, n_app), 3), "false_positives": fp,
        "false_negative_rate": round(fn / max(1, n_dec), 3), "false_negatives": fn,
        "unsafe_approvals": unsafe,
        "escalation_precision": None if esc_prec is None else round(esc_prec, 3),
        "escalation_recall": round(esc_rec, 3), "escalation_rate": round(len(esc) / n, 3),
        "weighted_cost_per_alert": round(cost, 3),
        "mean_seconds": round(statistics.mean(secs), 3), "p95_seconds": round(sorted(secs)[int(0.95 * (n - 1))], 3),
        "under_60s": sum(s < 60 for s in secs) / n, "groundedness": round(ok / max(1, ok + bad), 3),
        "ungrounded_claims_dropped": bad,
        "avg_cost_usd": round(statistics.mean(b.get("cost_usd", 0) for b in briefs), 6),
        "degraded_rate": round(sum(bool(b.get("degraded")) for b in briefs) / n, 3),
        "est_minutes_saved_per_alert": round(MANUAL_MIN - review - statistics.mean(secs) / 60, 2),
    }


def stratified(per=2):
    seen, out = {}, []
    for r in labels():
        if seen.get(r[2], 0) < per:
            seen[r[2]] = seen.get(r[2], 0) + 1; out.append(r)
    return out


def evaluate(version, provider="mock", limit=None, cfg_override=None, workers=6, subset=None, **kw):
    tools.warmup()
    rows = stratified(subset) if subset else labels()[:limit] if limit else labels()
    with ThreadPoolExecutor(workers) as ex:
        briefs = list(ex.map(lambda r: run_alert(r[0], version, provider=provider, cfg_override=cfg_override, **kw), rows))
    m = metrics(rows, briefs)
    by = {}
    for r, b in zip(rows, briefs):
        d = by.setdefault(r[2], {"label": r[1], "n": 0, "correct": 0, "actions": {}})
        d["n"] += 1; d["correct"] += b["action"] == r[1]
        d["actions"][b["action"]] = d["actions"].get(b["action"], 0) + 1
    return {"version": version, "provider": provider, "metrics": m, "by_scenario": by,
            "per_alert": [{"alert": r[0], "scenario": r[2], "label": r[1], "action": b["action"],
                           "p": b.get("p_fraud"), "model": b.get("model"), "esc": b.get("escalate_reasons")}
                          for r, b in zip(rows, briefs)]}


def print_report(res):
    m = res["metrics"]
    print(f"\n== {res['version']} on {res['provider']} ({m['n']} synthetic alerts) ==")
    for k, v in m.items():
        print(f"  {k:32s} {v}")
    print("  by scenario (correct/n, action counts):")
    for s, d in res["by_scenario"].items():
        print(f"    {s:22s} label={d['label']:9s} {d['correct']}/{d['n']}  {d['actions']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="v2"); ap.add_argument("--provider", default="mock")
    ap.add_argument("--limit", type=int); ap.add_argument("--out"); ap.add_argument("--subset", type=int, help="N alerts per scenario")
    a = ap.parse_args()
    t = time.time()
    res = evaluate(a.version, a.provider, a.limit, subset=a.subset, workers=3 if a.provider != "mock" else 6)
    print_report(res)
    print(f"  (wall {time.time() - t:.1f}s)")
    if a.out:
        json.dump(res, open(a.out, "w"), indent=1)
