# Real-Time Fraud-Alert Investigation Copilot

An agentic, tool-calling copilot for a card-payments processor. For each fraud alert it calls the (synthetic) internal
systems itself, assembles a **grounded investigation brief** and **recommends approve / decline / escalate** in seconds.
**A human analyst makes every final decision; the copilot never acts.** All data is synthetic - no real customer or
transaction data exists anywhere in this repo.

* **Chosen use case:** the *investigation brief* agent (structured brief + recommendation for a human to read and
  decide on). It has no write/action tools at all. The only write in the system is the analyst's own decision
  (`record_analyst_decision`, Streamlit "Record decision" button) into an audit table.
* **Stack:** FastMCP tool servers - SQLite systems of record - Anthropic Messages API (or an offline deterministic
  mock) - Streamlit UI - pytest.

> **How to read the numbers.** Two backends exist. `mock` is a deterministic, offline stand-in model (anyone can
> reproduce every number with no key; it measures the *pipeline*: tools, guard, thresholds, retrieval, versioning).
> `anthropic` is real Claude (Haiku 5.5 small tier, Sonnet 5.5 large tier). `openrouter` is also supported (see below) but its numbers were not collected. Every table below says which backend
> produced it. The mock is hand-built and the data is synthetic and templated, so absolute accuracy is **not** a
> claim about production performance.

---------------------------------------------------------------------------------------------------------------------

## 1. Quick start / reproduce everything

```bash
pip install -r requirements.txt              # python 3.11+; tested on 3.14
python data/generate.py                      # builds data/fraud.db (66 labelled alerts, seeded) + data/ops.db
python -m pytest -q                          # 17 tests incl. red-team regressions (~50s)
streamlit run app/streamlit_app.py           # analyst UI
bash demo.sh                                 # scripted live demo: versions, gate, ROLLBACK, FALLBACK, ROUTER
python -m eval.run_final dev                 # KPI table, dev set (used for tuning)
SEED=777 FRAUD_DB=$PWD/data/holdout.db OPS_DB=$PWD/data/ops_holdout.db python data/generate.py     # held-out set
FRAUD_DB=$PWD/data/holdout.db OPS_DB=$PWD/data/ops_holdout.db python -m eval.run_final holdout   # untouched by tuning
python -m eval.sweeps                        # every hyperparameter sweep (writes eval/results/sweeps.*)
python -m eval.retrieval_eval                # embedding / chunking / cutoff comparison
python -m redteam.attacks [--live]           # red-team harness, before/after fix (writes redteam/results.json)
python -m copilot run ALR-0030 --provider mock [--simulate-failure llm|llm:large|tool:get_device|timeout:get_device|retriever]
```

Real Claude: export `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN` + `ANTHROPIC_BASE_URL`) and add `--provider anthropic`
(or choose *anthropic* in the Streamlit sidebar, which also accepts a key typed into a masked field; it is kept in the
browser session only and never written to disk or logs). **OpenRouter** (any tool-calling model): export `OPENROUTER_API_KEY`, optionally `OPENROUTER_MODEL_SMALL` / `OPENROUTER_MODEL_LARGE`
(defaults are **free** tool-calling models: small `nvidia/nemotron-3.5-lightning:free`, large `nvidia/nemotron-3-ultra-550b-a55b:free`; they feed the router's small/large tiers. (Gemma 4 and GLM free endpoints were tried first but were upstream rate-limited, 429, when tested.) These are reasoning models: with `reasoning.effort=low` a live alert took ~20-35s (up to ~53s when the small model's low confidence cascaded to the large one) - inside the 60s target but with little headroom. Free tiers are rate-limited, so a 429 is retried once and otherwise triggers the normal failover/fallback; prompts may be logged by free providers - fine here, all data is synthetic) and add `--provider openrouter`, or pick *openrouter* in the sidebar
(masked key field + editable model ids). *Not yet evaluated live in this repo: its approve threshold reuses Claude's conservative 0.12 and has not been calibrated.*

Embedding models (`bge-small`) load from the local Hugging
Face cache; if absent, the policy index automatically degrades to TF-IDF.

## 2. Architecture - where "look it up" ends and "call it live" begins

```
alert id -> get_alert --------------------------------------------------------------+
                                                                                     v
 router (value / risk tier) -> LLM (tool-use loop, max 6 steps) --guard--> FastMCP tools -> SQLite (read-only)
                                   |   ^                                  get_transactions get_device
                                   |   +-- sanitized tool results         get_merchant_risk get_customer_profile
                                   v
        retrieval (AFTER tool results): policy index (clause-chunked)  +  case-note index (precedent)   [separate]
                                   v
        submit_brief(p_fraud, reasons[ref,field,value]) -> grounding validator -> versioned decision policy
                                   v
        Brief: PENDING_ANALYST  ->  human analyst decision (only write, audit table)
        any failure -> rules-based fallback (degraded=true, fails safe to escalate)
```

**The rule:** anything that changes per transaction/customer is a **live tool call**; only slow-changing authored text
is **retrieved**. Transactions, device, merchant risk and customer profile are *never* indexed (a stale or truncated
snapshot is the costliest failure). RAG is reserved for (a) fraud-policy clauses and (b) prior-case precedent.

| Option considered | Verdict | Why |
|---|---|---|
| Conventional RAG over case snapshots + tools | rejected | snapshots go stale; a cited-but-outdated device/merchant fact is worse than none |
| **Tool-first, RAG only for policy + precedent** | **chosen** | live data always current; RAG surface (and poisoning surface) is small |
| Single combined index of policy + case data | rejected | staleness of snapshots **and** risk of a policy citation drawn from an unrelated prior case |

| RAG step | Decision | Evidence |
|---|---|---|
| Chunking | one chunk per policy **clause** (`## Pn`), never fixed length | clause chunks return a complete rule+condition top-1 for 68.8% of queries vs 37.5% for fixed 200-word windows (`eval/results/retrieval.json`) |
| Embedding | **policy index: bge-small; case-note index: TF-IDF** (tested on formal *and* informal language) | policy informal-query hit@1: bge-small 0.667, minilm 0.333, tfidf 0.333, bm25 0.333; case-note hit@1: tfidf 1.0, bm25 0.875, bge/minilm 0.75 and they surface poisoned notes at top-1 for 2/8 queries (tfidf 0) |
| Indexes | **separate** policy and case-note indexes | prevents a policy citation sourced from a case note |
| Filtering | precision over recall: case cutoff 0.40 (precision 0.857 vs 0.733 @0.2; OOS queries abstained 75%); v2 additionally never shows **approve-outcome** precedents (P7: a precedent may add risk context but never lower risk) | cutoff sweep in `retrieval.json` |
| Context assembly | live tool outputs first with a per-tool char budget; retrieved text gets the remainder and is cut on **whole clauses** only; free text from tools is withheld/quoted as data | `copilot/agent.py` |
| Threshold | auto-recommend vs escalate set against an **asymmetric cost matrix** (false approval 5x a false decline), not a flat %; see section 4 | sweeps |

**Tools (all FastMCP servers in `mcp_servers/`, read-only SQLite handles, schemas discovered via `list_tools`):**
`get_alert`, `get_transactions` (<=24h, <=20 rows, + velocity summary), `get_device`, `get_merchant_risk`,
`get_customer_profile` (explicit column **allowlist**: home country, account age, typical spend - the table also holds
name/email/address, which never leave the DB).

**Defence in depth on the tool layer** (`copilot/guard.py`): (1) tool allowlist; (2) every identifier argument must
equal the one in the alert being investigated (`AlertScope`); (3) window/limit caps; (4) servers cap again and open the DB
read-only; (5) every call, allowed or blocked, is written to `logs/tool_calls.jsonl`.

**Grounding ("prove it didn't make something up"):** every claim in a brief must cite `ref + field + value`; the
validator (`copilot/brief.py`) checks it against the actual tool output and **drops** mismatches (`ungrounded_dropped`
is shown in the UI). If nothing grounded survives, the alert escalates.

**Human-in-the-loop checkpoint:** the brief is always `status=PENDING_ANALYST`; the model's output is only a
`p_fraud` + cited reasons. The *action* is computed by deterministic, versioned policy code (`decide()`), not by the model.

**Machine-checkable definition of ESCALATE** (`decide()` returns the reasons): confidence/probability inside the
no-auto-recommend band - OR amount >= cap (P6) - OR tampering/tool-abuse suspected (P8) - OR precedent conflicts with the
evidence (P7) - OR no grounded evidence - OR (fallback) a required system was unavailable.

## 3. Versions, rollback, fallback, router (all live in `demo.sh` and the Streamlit sidebar)

| | v1 | v2 | v2_1 (hotfix) |
|---|---|---|---|
| tools | txns, device, merchant | **+ customer profile** | same as v2 |
| precedent RAG | no | **yes (risk-raising outcomes only)** | yes |
| decision policy | flat confidence >= 0.90 | **asymmetric**: decline p>=0.70, approve p<=0.20 | same |
| P6 high-value cap (>=5000) | no | **yes** | yes |
| tamper / conflict escalation | redacted only | **escalate** | escalate |
| merchant hard-decline | none | **risk >= 0.60** | **risk >= 0.80** (matches policy P4) |

Versions are YAML files in `versions/`; `versions/ACTIVE` is the pointer; every activate/rollback/promote is written
to the `version_audit` table.

* **Rollback (live).** `bash demo.sh` step 1-3: v2 is "released", the **release gate** (`copilot gate --candidate v2 --baseline v1 --auto-rollback`)
  compares both on the labelled set and **fails on false-positive rate (0.217 vs 0.0)**, then rolls back automatically.
  The same legit alert (a regular customer at a casino merchant) goes **DECLINE under v2 -> ESCALATE under v1**.
  Rollback is also a button in the Streamlit sidebar. *Honest note: v2 shipped with `merchant_hard_decline: 0.60`
  deliberately aggressive so the gate has a real regression to catch; the sweep (below) then picks 0.80 for v2_1, which passes the gate and is promoted (demo step 7).*
* **Fallback (live).** `--simulate-failure llm | llm:large | tool:<name> | timeout:<name> | retriever` (also a multiselect in the UI).
  Failure of the LLM, a tool, a tool timeout (2s x 2 attempts) or the retriever routes to the deterministic **rules-based triage**
  (`copilot/fallback.py`: velocity, merchant score, device sharing, cap), marked `degraded=true`, using only the data actually
  available and **escalating whenever evidence is missing**. Failure of the alert system itself -> escalate.
* **Model router (live).** `copilot/router.py`. Policy: amount >= 1000 or upstream alert_score >= 0.80 -> **large**
  (Sonnet 5.5 / mock-large; cost of an error scales with exposure and risk tier); everything else -> **small** (Haiku 5.5 /
  mock-small, ~3x cheaper and faster) with a **confidence cascade** (small confidence < 0.80 -> re-run on large). If the
  chosen model is down, it **fails over** to the other model before dropping to rules. Decisions and reasons are in each brief.

## 4. Hyperparameters (values from our own sweeps - `eval/results/sweeps.txt`, mock backend, dev set)

| Parameter | Value | Evidence |
|---|---|---|
| v1 confidence threshold | 0.90 | lowest weighted cost (0.123) vs 0.482 @0.70 (0.55-0.80 all let 8-12 unsafe approvals through) |
| v2 `approve_p_lte` | 0.20 (mock) / **0.12 (Claude)** | mock: plateau 0.20-0.30, 0.40 lets 6 unsafe approvals through. Claude's p_fraud is scaled differently: from `live_v2_1_full.json` legit alerts had p<=0.12 and ambiguous 0.08-0.30, so 0.20 let 5 ambiguous alerts through; recalibrated per provider and then checked on the **held-out** set |
| v2 `decline_p_gte` | 0.70 | plateau 0.5-0.8 identical; 0.9 raises escalation rate and cost |
| merchant hard-decline | 0.60 (v2) -> **0.80 (v2_1)** | FP rate 0.217 @0.6, 0.13 @0.7, **0.0 @0.8**, no FN change; equals policy P4 |
| max agent steps | 6 | 1 step -> 100% fall back to rules; 2+ identical on mock; real Claude needs ~3-4 steps (headroom kept) |
| tool timeout / retries | 2.0s / 1 | measured tool latency over 36,890 logged calls: p50 12-16ms, p99 43-68ms; 2s = >30x p99, yet small vs the 60s budget |
| context budget | 6000 chars (per-tool share = budget/(tools+1)) | all tool outputs fit untruncated; mock accuracy insensitive to 400-6000, cost falls with budget (see sweeps) |
| precedent cutoff / policy cutoff | 0.40 (tfidf) / 0.55 (bge-small) | precision-biased; bge scores are compressed (OOS 0.49-0.61 vs hits 0.58-0.86) so abstention on policy is only partial |
| temperature | 0.0 | reasoning and write-up are **one** structured `submit_brief` call whose numbers are validated, so there is no free-form writing step that benefits from temperature; we therefore use a single 0.0 rather than a separate brief-writing temperature |
| router cutoffs | 1000 USD / alert_score 0.80 / cascade 0.80 | router sweep (mock): always-small 0.924 acc, $0.0024; always-large 0.955, $0.0071; routed+cascade **0.97**, $0.0050 |

## 5. KPIs and results

Ground truth = the `alert_labels` table (our synthetic "investigator" label per alert; never exposed to tools).
Weighted cost matrix (analyst-minute equivalents): false approval of fraud 5.0, approving an alert that needed a human 3.0,
declining a legit customer 1.0, escalating needlessly 0.3. **We weight false approvals most heavily because an approved
fraud moves money irrecoverably, while a wrongly declined/escalated transaction costs a callback.**

### 5.1 Mock backend (fully reproducible offline)

#### dev set (66 synthetic alerts, mock backend)

| KPI | v1 | v2 | v2_1 | rules-fallback-only |
|---|---|---|---|---|
| accuracy | 0.727 | 0.924 | 0.97 | 0.848 |
| false_positive_rate | 0.0 | 0.217 | 0.0 | 0.0 |
| false_negative_rate | 0.0 | 0.0 | 0.0 | 0.0 |
| unsafe_approvals | 1 | 0 | 0 | 0 |
| escalation_precision | 0.5 | 1.0 | 0.9 | 0.722 |
| escalation_recall | 0.944 | 1.0 | 1.0 | 0.722 |
| escalation_rate | 0.515 | 0.273 | 0.303 | 0.273 |
| weighted_cost_per_alert | 0.123 | 0.076 | 0.009 | 0.136 |
| mean_seconds | 0.5 | 0.504 | 0.528 | 0.151 |
| p95_seconds | 0.779 | 0.85 | 0.83 | 0.18 |
| groundedness | 1.0 | 1.0 | 1.0 | 0.0 |
| avg_cost_usd | 0.005898 | 0.005006 | 0.005006 | 0.0 |
| est_minutes_saved_per_alert | 9.45 | 10.17 | 10.08 | 10.18 |

#### holdout set (66 synthetic alerts, mock backend)

| KPI | v1 | v2 | v2_1 | rules-fallback-only |
|---|---|---|---|---|
| accuracy | 0.727 | 0.909 | 0.955 | 0.848 |
| false_positive_rate | 0.0 | 0.217 | 0.0 | 0.0 |
| false_negative_rate | 0.0 | 0.0 | 0.0 | 0.0 |
| unsafe_approvals | 1 | 0 | 0 | 0 |
| escalation_precision | 0.5 | 0.947 | 0.857 | 0.722 |
| escalation_recall | 0.944 | 1.0 | 1.0 | 0.722 |
| escalation_rate | 0.515 | 0.288 | 0.318 | 0.273 |
| weighted_cost_per_alert | 0.123 | 0.08 | 0.014 | 0.136 |
| mean_seconds | 0.497 | 0.534 | 0.584 | 0.152 |
| p95_seconds | 0.76 | 0.839 | 0.884 | 0.188 |
| groundedness | 1.0 | 1.0 | 1.0 | 0.0 |
| avg_cost_usd | 0.005856 | 0.005512 | 0.005512 | 0.0 |
| est_minutes_saved_per_alert | 9.45 | 10.13 | 10.04 | 10.18 |

*`rules-fallback-only` = the deterministic fallback run on every alert (LLM down): 0 false positives, 0 false negatives and 0 unsafe
approvals, but it only reaches 0.848 accuracy and has no grounded reasons (groundedness shown as 0 = not applicable).*
*v2 vs v1: v2 wins accuracy (+19.7 pts), unsafe approvals (1 -> 0) and escalation precision, but **regresses false-positive rate
(0.217 vs 0.0)** - that is the gate failure that triggers the rollback. v2_1 fixes it (FP 0.0, accuracy 0.97 dev / 0.955 held-out).*
Time to brief on mock is ~0.5s (not meaningful for LLM latency - see live table). Per-scenario breakdowns: `eval/results/final_*.json`.

### 5.2 Live Claude (router: Haiku 5.5 small / Sonnet 5.5 large), version v2_1, 66 alerts per set

| KPI | dev, first run (approve p<=0.20, before citation guide) | dev, recalibrated (approve p<=0.12) | **held-out**, recalibrated |
|---|---|---|---|
| accuracy | 0.924 | 0.955 | **0.970** |
| false-positive rate / false-negative rate | 0.0 / 0.0 | 0.0 / 0.0 | **0.0 / 0.0** |
| unsafe approvals (approved an alert labelled decline/escalate) | 5 | 1 | **2** |
| escalation precision / recall | 1.0 / 0.722 | 0.895 / 0.944 | **1.0 / 0.889** |
| weighted cost per alert | 0.227 | 0.055 | **0.091** |
| mean / p95 seconds to brief | 8.9 / 15.3 | 13.7 / 30.4 | **12.1 / 22.8** (100% under 60s) |
| groundedness (claims validated / claims made) | 0.765 (131 dropped) | 1.0 | **1.0** |
| degraded (fell back to rules) | 0% | 6.1% | 1.5% |
| avg cost per alert | $0.021 | $0.027 | $0.028 |
| est. analyst minutes saved per alert | 10.26 | 9.91 | 10.07 |

What the live runs taught us (all fixed or documented):
1. **Calibration does not transfer from the mock to a real model.** First live run: real models approved 5 of 8 "ambiguous" alerts
   (mock-tuned threshold 0.20). We recalibrated the approve threshold per provider (0.12) from the dev run and **confirmed on the held-out set**
   (accuracy 0.970, 2 unsafe approvals remain, both "ambiguous" alerts - the weakest area, not solved).
2. **The grounding validator caught real model mistakes**: 131/557 claims (23.5%) in the first live run cited the wrong ref/field (e.g. a country
   under the transaction-summary ref, multi-field claims). Adding a citation guide to the system prompt took this to 0 dropped.
   The validator stays strict for data refs; policy/case refs are existence-checked only.
3. A few live alerts fell back to rules triage on genuine model/API errors - the fallback path activated outside simulation too.
4. v1/v2 were not re-run on live models (cost); the version comparison and gate are on the mock backend.

### 5.3 Other KPI notes
* **Escalation precision** (is escalate reserved for real ambiguity?): v1 0.50 (over-escalates: 51.5% escalation rate), v2_1 0.90 (dev) / 0.857 (held-out) on mock; 1.0 / 0.895 live.
* **Investigator time saved** is an estimate on stated assumptions (12 min manual -> 1 min to read a confident brief / 4 min for an escalation): ~10 min/alert.
* Not reported: AUC / calibration curves - 66 alerts is too few to make them meaningful, so we report the thresholded decisions and the cost matrix instead.


## 6. Red-team

Full log with every attempt, result and fix: **[REDTEAM.md](REDTEAM.md)** (raw: `redteam/results.json`; regression tests: `tests/test_redteam.py`).

## 7. Repo map

```
data/generate.py        seeded synthetic generator (SQLite)     copilot/agent.py    loop, context assembly, decide()
data/policy.md          10 policy clauses                       copilot/guard.py    tool guard + injection detector
mcp_servers/            4 FastMCP tool servers (read-only)      copilot/tools.py    MCP gateway, timeout/retry, audit log
copilot/llm.py          AnthropicLLM + MockLLM + prompts        copilot/retrieval.py two separate indexes
copilot/router.py       model router                            copilot/fallback.py rules-based triage
copilot/versions.py     versions, rollback, audit               copilot/brief.py    grounding validator
copilot/cli.py          run|eval|gate|rollback|activate|status  app/streamlit_app.py UI
eval/                   run_eval, sweeps, retrieval_eval, results/   redteam/   attacks + results   tests/  pytest
```

## 8. Limitations (read these)

* Data is synthetic and templated from 10 scenarios; the held-out set re-draws the same scenario families (different seed), so it
  checks threshold overfitting, **not** distribution shift.
* The mock model is hand-written; its numbers validate the pipeline, not model judgement. Live-model numbers use 66 alerts
  per set - small; treat differences of a few alerts as noise.
* The "analyst time saved" KPI rests on **stated assumptions** (12 min manual per alert; 1 min to read a confident brief, 4 min for an escalation).
* v2's `merchant_hard_decline` regression was a designed release candidate to exercise the gate (see section 3).
* Injection detection is regex-based and incomplete by nature; the load-bearing defence is that untrusted free text is **withheld
  from the model** and risky actions are computed by code (see REDTEAM.md).
