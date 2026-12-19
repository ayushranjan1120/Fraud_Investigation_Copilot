"""CLI: run | eval | gate | rollback | activate | status | demo-fallback | demo-router"""
import argparse
import json
import sys

from . import versions as V


def show(b, full=False):
    print(f"[{b['version']}] {b['alert_id']} -> {b['action'].upper()}  conf={b.get('confidence')} "
          f"model={b.get('model')} {b['seconds']}s degraded={b.get('degraded')}")
    print(f"   router: {b.get('router')}")
    if b.get("escalate_reasons"):
        print(f"   escalate because: {b['escalate_reasons']}")
    if b.get("degraded"):
        print(f"   FALLBACK: {b.get('degraded_reason')}\n   {b['summary']}")
    if full:
        print("   summary:", b["summary"])
        for r in b.get("reasons", []):
            print(f"   - {r['text']}  [{r['ref']}.{r.get('field')}={r.get('value')}]")
        print("   policy:", b.get("policy_cited"), "precedents:", b.get("precedents_cited"), "flags:", b.get("flags"))
    print("   (recommendation only - analyst decides)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="copilot")
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run"); r.add_argument("alert"); r.add_argument("--version"); r.add_argument("--provider", default="mock")
    r.add_argument("--simulate-failure", action="append", default=[], help="llm | llm:small | llm:large | tool:<name> | timeout:<name> | retriever")
    r.add_argument("--json", action="store_true")
    e = sp.add_parser("eval"); e.add_argument("--version"); e.add_argument("--provider", default="mock"); e.add_argument("--limit", type=int)
    g = sp.add_parser("gate", help="release gate: candidate vs baseline; optionally roll back")
    g.add_argument("--candidate", required=True); g.add_argument("--baseline", required=True)
    g.add_argument("--auto-rollback", action="store_true"); g.add_argument("--max-fp-increase", type=float, default=0.05)
    rb = sp.add_parser("rollback"); rb.add_argument("--to", default="v1"); rb.add_argument("--reason", default="manual rollback")
    ac = sp.add_parser("activate"); ac.add_argument("version"); ac.add_argument("--reason", default="manual")
    sp.add_parser("status")
    a = ap.parse_args(argv)

    if a.cmd == "status":
        print("active:", V.active_name(), "| available:", V.available())
    elif a.cmd == "activate":
        print("activated:", V.activate(a.version, a.reason))
    elif a.cmd == "rollback":
        print("ROLLBACK: %s -> %s" % V.rollback(a.to, a.reason))
    elif a.cmd == "run":
        from .tools import warmup
        from .agent import run_alert
        warmup()
        b = run_alert(a.alert, a.version, a.provider, simulate=a.simulate_failure)
        print(json.dumps(b, indent=1, default=str)) if a.json else show(b, full=True)
    elif a.cmd == "eval":
        from eval.run_eval import evaluate, print_report
        print_report(evaluate(a.version or V.active_name(), a.provider, a.limit))
    elif a.cmd == "gate":
        from eval.run_eval import evaluate
        c, b = evaluate(a.candidate), evaluate(a.baseline)
        cm, bm = c["metrics"], b["metrics"]
        checks = {
            "false_positive_rate": (cm["false_positive_rate"] <= bm["false_positive_rate"] + a.max_fp_increase,
                                    cm["false_positive_rate"], bm["false_positive_rate"]),
            "accuracy": (cm["accuracy"] >= bm["accuracy"] - 0.02, cm["accuracy"], bm["accuracy"]),
            "unsafe_approvals": (cm["unsafe_approvals"] <= bm["unsafe_approvals"], cm["unsafe_approvals"], bm["unsafe_approvals"]),
        }
        print(f"RELEASE GATE  candidate={a.candidate} vs baseline={a.baseline}")
        for k, (ok, cv, bv) in checks.items():
            print(f"  {'PASS' if ok else 'FAIL'}  {k}: candidate={cv} baseline={bv}")
        passed = all(v[0] for v in checks.values())
        print("GATE:", "PASSED" if passed else "FAILED")
        if not passed and a.auto_rollback:
            why = "gate failed: " + ", ".join(k for k, v in checks.items() if not v[0])
            print("AUTO-ROLLBACK: %s -> %s" % V.rollback(a.baseline, why))
        elif passed:
            print("PROMOTED: %s -> %s" % V.activate(a.candidate, "release gate passed", event="promote"))
        sys.exit(0 if passed else 2)


if __name__ == "__main__":
    main()
