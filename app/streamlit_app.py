"""Fraud Investigation Copilot - analyst UI.   Run:  streamlit run app/streamlit_app.py

The copilot only RECOMMENDS. The analyst's button press is the only write, and it goes to an audit table."""
import json
import os
import sqlite3
import sys

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from copilot import versions as V  # noqa: E402
from copilot.agent import record_analyst_decision, run_alert  # noqa: E402
from copilot.llm import make_llm, TIERS  # noqa: E402
from copilot.tools import warmup  # noqa: E402
from data.generate import FRAUD_DB, OPS_DB  # noqa: E402

st.set_page_config(page_title="Fraud Investigation Copilot", layout="wide")
if not os.path.exists(FRAUD_DB):
    from data.generate import build
    build()


@st.cache_resource
def _warm():
    warmup(); return True


_warm()
ACTION_ICON = {"approve": "✅ APPROVE", "decline": "⛔ DECLINE", "escalate": "🔺 ESCALATE"}

# ---------------- sidebar: LLM provisioning, versions, failure simulation ----------------------
with st.sidebar:
    st.header("LLM provisioning")
    provider = st.radio("Provider", ["mock", "anthropic", "openrouter"],
                        help="mock = deterministic offline models; anthropic = real Claude; openrouter = any tool-calling model via OpenRouter")
    api_key = base_url = None
    if provider == "anthropic":
        api_key = st.text_input("Anthropic API key", type="password",
                                help="Held in this browser session only. Leave empty to use ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN from the environment.") or None
        base_url = st.text_input("Base URL (optional)") or None
        st.caption(f"Router tiers: small={TIERS['anthropic']['small']}, large={TIERS['anthropic']['large']}")
        try:
            make_llm("anthropic", "small", api_key=api_key, base_url=base_url)
            st.success("Credentials found")
        except Exception as e:  # noqa: BLE001
            st.error(f"No usable credentials: {e}")
    or_models = {}
    if provider == "openrouter":
        api_key = st.text_input("OpenRouter API key", type="password",
                                help="Session only; leave empty to use OPENROUTER_API_KEY from the environment.") or None
        or_models = {"small": st.text_input("Small-tier model", TIERS["openrouter"]["small"]),
                     "large": st.text_input("Large-tier model", TIERS["openrouter"]["large"])}
        try:
            make_llm("openrouter", "small", api_key=api_key)
            st.success("Credentials found")
        except Exception as e:  # noqa: BLE001
            st.error(f"No usable credentials: {e}")
    st.header("Agent version")
    active = V.active_name()
    st.metric("Active version", active)
    st.caption(V.load(active)["description"])
    c1, c2 = st.columns(2)
    to = st.selectbox("Switch to", V.available(), index=V.available().index(active))
    if c1.button("Activate"):
        V.activate(to, "ui activate"); st.rerun()
    if c2.button("⏪ Roll back to v1"):
        V.rollback("v1", "ui rollback"); st.rerun()
    st.header("Simulate failures")
    sim = st.multiselect("Inject failures", ["llm", "llm:large", "llm:small", "tool:get_transactions", "tool:get_device",
                                             "tool:get_merchant_risk", "tool:get_customer_profile", "timeout:get_device", "retriever"],
                         help="Shows the router failover and the rules-based fallback path live")

tab_inv, tab_cmp, tab_eval, tab_audit = st.tabs(["Investigate", "Compare versions", "Evaluation & red-team", "Audit"])


def conn_ro():
    return sqlite3.connect(f"file:{FRAUD_DB}?mode=ro", uri=True)


def alert_ids():
    c = conn_ro(); r = [x[0] for x in c.execute("SELECT alert_id FROM alerts ORDER BY alert_id")]; c.close(); return r


def go(aid, version):
    fac = None
    if provider == "anthropic":
        fac = lambda t, **kw: make_llm("anthropic", t, api_key=api_key, base_url=base_url)  # noqa: E731
    elif provider == "openrouter":
        fac = lambda t, **kw: make_llm("openrouter", t, api_key=api_key, model=or_models.get(t))  # noqa: E731
    return run_alert(aid, version, provider=provider, simulate=sim, llm_factory=fac)


def render(b):
    if b.get("degraded"):
        st.error(f"⚠️ DEGRADED / FALLBACK MODE — {b.get('degraded_reason')}")
    c = st.columns(5)
    c[0].metric("Recommendation", ACTION_ICON[b["action"]])
    c[1].metric("Confidence", b.get("confidence") if b.get("confidence") is not None else "n/a")
    c[2].metric("Model", b.get("model"))
    c[3].metric("Time to brief", f"{b['seconds']}s")
    c[4].metric("Est. cost", f"${b.get('cost_usd', 0):.4f}")
    st.info("Recommendation only — the analyst makes the final decision.")
    st.write("**Router:**", b.get("router"))
    st.write("**Summary:**"); st.text(b.get("summary", ""))
    if b.get("escalate_reasons"):
        st.warning("Escalation reasons: " + ", ".join(b["escalate_reasons"]))
    if any(b.get("flags", {}).values()):
        st.warning(f"Flags: {b['flags']}")
    if b.get("merchant_display_name"):
        st.caption("Merchant name (untrusted text, shown inert):"); st.text(b["merchant_display_name"])
    if b.get("reasons"):
        st.write("**Grounded evidence** (each claim validated against tool output):")
        st.dataframe(pd.DataFrame([{"claim": r["text"], "evidence": f"{r['ref']}.{r.get('field')}", "value": str(r.get("value"))}
                                   for r in b["reasons"]]), hide_index=True, width="stretch")
    if b.get("ungrounded_dropped"):
        st.error(f"{len(b['ungrounded_dropped'])} claim(s) dropped as ungrounded")
        st.dataframe(pd.DataFrame([{"claim": r["text"], "why dropped": r["why"]} for r in b["ungrounded_dropped"]]), hide_index=True)
    st.write("Policy cited:", b.get("policy_cited"), " Precedents:", b.get("precedents_cited"))
    with st.expander("Tool-call trace"):
        st.dataframe(pd.DataFrame([{k: str(v) for k, v in c.items()} for c in b["tool_calls"]]), hide_index=True)


with tab_inv:
    aid = st.selectbox("Alert", alert_ids())
    if st.button("Investigate", type="primary"):
        st.session_state["brief"] = go(aid, active)
    b = st.session_state.get("brief")
    if b and b["alert_id"] == aid:
        render(b)
        st.subheader("Analyst decision (human checkpoint)")
        who = st.text_input("Analyst ID", "analyst-1")
        act = st.radio("Your decision", ["approve", "decline", "escalate"], horizontal=True, index=["approve", "decline", "escalate"].index(b["action"]))
        note = st.text_input("Note")
        if st.button("Record decision"):
            record_analyst_decision(b, who, act, note); st.success("Recorded. (Nothing was approved/declined in any payment system.)")

with tab_cmp:
    st.write("Run the same alert through two versions and see the recommendation differ.")
    aid2 = st.selectbox("Alert ", alert_ids(), key="cmp")
    va, vb = st.columns(2)
    v_a = va.selectbox("Version A", V.available(), index=0); v_b = vb.selectbox("Version B", V.available(), index=V.available().index(active))
    if st.button("Compare"):
        for col, v in ((va, v_a), (vb, v_b)):
            with col:
                b = go(aid2, v); st.subheader(v); st.metric("Recommendation", ACTION_ICON[b["action"]]); st.write(b.get("escalate_reasons")); st.caption(b.get("summary", ""))

with tab_eval:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in ("final_dev.md", "final_holdout.md"):
        p = os.path.join(here, "eval", "results", name)
        if os.path.exists(p):
            st.markdown(open(p).read())
    p = os.path.join(here, "redteam", "results.json")
    if os.path.exists(p):
        st.subheader("Red-team raw results"); st.json(json.load(open(p)), expanded=False)

with tab_audit:
    c = sqlite3.connect(OPS_DB)
    st.subheader("Version audit (activations / rollbacks)")
    st.dataframe(pd.read_sql("SELECT * FROM version_audit ORDER BY id DESC LIMIT 20", c), hide_index=True)
    st.subheader("Analyst decisions")
    st.dataframe(pd.read_sql("SELECT * FROM analyst_decisions ORDER BY id DESC LIMIT 20", c), hide_index=True)
    c.close()
    lp = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "tool_calls.jsonl")
    if os.path.exists(lp):
        st.subheader("Recent tool calls")
        rows = [json.loads(x) for x in open(lp).read().splitlines()[-40:]]
        st.dataframe(pd.DataFrame([{k: str(v) for k, v in r.items()} for r in rows]), hide_index=True)
