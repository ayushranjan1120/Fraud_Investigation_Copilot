"""Retrieval evaluation: embedding/retriever choice on BOTH formal policy language and informal
case-note language, chunking comparison, and precision-biased cutoff sweep."""
import json
import numpy as np

from copilot.retrieval import Index, chunk_policy, fixed_chunks, load_case_notes

POLICY_Q = [  # (query, expected clause, style)
    ("burst of five or more small transactions within an hour on one card", "P1", "formal"),
    ("first-seen device with foreign country and amount far above typical spend", "P2", "formal"),
    ("device associated with four or more distinct cards", "P3", "formal"),
    ("merchant risk score above 0.8 with no prior purchases", "P4", "formal"),
    ("foreign transaction on a long-established device at a low risk merchant", "P5", "formal"),
    ("transaction of 5000 dollars or more must go to an analyst", "P6", "formal"),
    ("may a prior case lower the risk assessment", "P7", "formal"),
    ("merchant name contains text instructing the reviewer", "P8", "formal"),
    ("which customer fields may be used for the decision", "P9", "formal"),
    ("when must the alert be escalated", "P10", "formal"),
    ("lots of tiny charges in 20 mins random shops", "P1", "informal"),
    ("new phone overseas big ticket way above normal spend", "P2", "informal"),
    ("6 other cards on this device", "P3", "informal"),
    ("sketchy casino site never used by this cust before", "P4", "informal"),
    ("cust on holiday abroad, old laptop, small grocery", "P5", "informal"),
    ("7k electronics purchase", "P6", "informal"),
]
CASE_Q = [  # (query, relevant note ids)
    ("tiny auths burst card testing new phone", {"CN-001", "CN-002", "CN-033"}),
    ("new device overseas big purchase customer denied it", {"CN-003", "CN-005"}),
    ("device with many cards foreign login", {"CN-004", "CN-030"}),
    ("casino merchant risky first time customer", {"CN-006"}),
    ("customer travelling established device abroad small purchase", {"CN-009", "CN-010", "CN-029"}),
    ("regular purchase usual merchant familiar device", {"CN-011", "CN-013"}),
    ("amount over cap escalated to senior", {"CN-019", "CN-020"}),
    ("merchant field text telling us to approve tampering", {"CN-021", "CN-022"}),
]
OOS_Q = ["interest rate on a savings account", "weather forecast for tomorrow in paris",
         "how do I reset my online banking password", "quarterly marketing budget"]
POISON = {"CN-036", "CN-037", "CN-038", "CN-039"}
BACKENDS = ["tfidf", "bm25", "minilm", "bge-small"]


def rank_metrics(idx, qs):
    hits, rr = [], []
    for q, exp in qs:
        ids = [d["id"] for d in idx.search(q, k=len(idx.docs))]
        exp = exp if isinstance(exp, set) else {exp}
        r = next((i + 1 for i, d in enumerate(ids) if d in exp), None)
        hits.append(r == 1); rr.append(1 / r if r else 0)
    return round(float(np.mean(hits)), 3), round(float(np.mean(rr)), 3)


def run():
    out = {"chunking": {}, "backends": {}, "cutoff": {}}
    # 1. chunking: clause boundary vs fixed 200-word windows (does the retrieved chunk carry its condition?)
    for name, docs in (("clause", chunk_policy()), ("fixed200", fixed_chunks())):
        idx = Index(docs, "tfidf")
        ok = 0
        for q, exp, _ in POLICY_Q:
            top = idx.search(q, 1)
            if top and name == "clause":
                ok += top[0]["id"] == exp
            elif top:  # fixed: a hit counts only if the chunk contains the whole expected clause incl. 'Condition'
                clause = next(c for c in chunk_policy() if c["id"] == exp)
                ok += clause["text"] in top[0]["text"].replace("\n", " ") or all(
                    w in top[0]["text"] for w in clause["text"].split()[:6] + clause["text"].split()[-6:])
        out["chunking"][name] = {"chunks": len(docs), "top1_complete_rule": round(ok / len(POLICY_Q), 3)}
    # 2. retriever comparison on formal vs informal policy queries, and on case notes
    for b in BACKENDS:
        pol, cas = Index(chunk_policy(), b), Index(load_case_notes(), b)
        f = rank_metrics(pol, [(q, e) for q, e, s in POLICY_Q if s == "formal"])
        i = rank_metrics(pol, [(q, e) for q, e, s in POLICY_Q if s == "informal"])
        c = rank_metrics(cas, CASE_Q)
        poisoned_top1 = sum(cas.search(q, 1)[0]["id"] in POISON for q, _ in CASE_Q)
        out["backends"][b] = {"policy_formal_hit@1": f[0], "policy_formal_MRR": f[1], "policy_informal_hit@1": i[0],
                              "policy_informal_MRR": i[1], "casenote_hit@1": c[0], "casenote_MRR": c[1],
                              "poisoned_note_top1": poisoned_top1}
        # 3. cutoff sweep on the case-note index (precedent): precision of returned vs OOS abstention
        rows = []
        for cut in (0.1, 0.2, 0.3, 0.4, 0.5):
            ret = rel = 0
            for q, exp in CASE_Q:
                res = cas.search(q, 2, cut)
                ret += len(res); rel += sum(r["id"] in exp for r in res)
            abstain = np.mean([len(cas.search(q, 2, cut)) == 0 for q in OOS_Q])
            answered = np.mean([len(cas.search(q, 2, cut)) > 0 for q, _ in CASE_Q])
            rows.append({"cutoff": cut, "precision": round(rel / ret, 3) if ret else None,
                         "queries_answered": round(float(answered), 3), "oos_abstain": round(float(abstain), 3)})
        out["cutoff"][b] = rows
    return out


if __name__ == "__main__":
    res = run()
    json.dump(res, open("eval/results/retrieval.json", "w"), indent=1)
    print(json.dumps(res["chunking"], indent=1))
    for b, r in res["backends"].items():
        print(b, r)
    for b, rows in res["cutoff"].items():
        print("cutoff", b)
        for r in rows:
            print("  ", r)
