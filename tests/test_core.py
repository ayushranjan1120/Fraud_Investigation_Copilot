import json
import pytest
from copilot import agent as A, guard as G, versions as V
from copilot.brief import validate
from copilot.llm import make_llm
from copilot.retrieval import chunk_policy, Retriever
from copilot.tools import Gateway, tool_schemas
from tests.conftest import alert_of


def test_tools_are_read_only_and_discovered_from_mcp():
    names = set(tool_schemas())
    assert names == {"get_alert", "get_transactions", "get_device", "get_merchant_risk", "get_customer_profile"}
    assert all(n.startswith("get_") for n in names)  # no write/action tool exists


def test_guard_blocks_out_of_scope_and_allows_in_scope():
    a = Gateway(log=False).call("get_alert", {"alert_id": alert_of("legit_home", 0)})
    other = Gateway(log=False).call("get_alert", {"alert_id": alert_of("legit_home", 1)})
    gw = Gateway(G.AlertScope(a), log=False)
    assert gw.call("get_customer_profile", {"card_id": a["card_id"]})["card_id"] == a["card_id"]
    for tool, args in [("get_customer_profile", {"card_id": other["card_id"]}), ("get_device", {"device_id": other["device_id"]}),
                       ("get_transactions", {"card_id": a["card_id"], "merchant_id": a["merchant_id"], "as_of": a["ts"], "limit": 999}),
                       ("get_all_customers", {})]:
        with pytest.raises(G.GuardViolation):
            gw.call(tool, args)


def test_profile_tool_returns_allowlist_only():
    a = Gateway(log=False).call("get_alert", {"alert_id": alert_of("legit_home")})
    prof = Gateway(log=False).call("get_customer_profile", {"card_id": a["card_id"]})
    assert set(prof) == {"card_id", "home_country", "account_age_days", "typical_spend"}


def test_policy_chunks_are_whole_clauses():
    ch = chunk_policy()
    assert [c["id"] for c in ch] == [f"P{i}" for i in range(1, 11)]
    assert all(c["text"].rstrip().endswith(".") for c in ch)           # never cut mid-rule
    assert all("Condition" in c["text"] for c in ch if c["id"] in ("P1", "P2", "P3", "P5"))  # rule travels with its condition


def test_policy_and_case_indexes_are_separate():
    r = Retriever()
    assert {d["id"][0] for d in r.policy.docs} == {"P"} and {d["id"][:2] for d in r.cases.docs} == {"CN"}


def test_grounding_validator_drops_invented_claims():
    aid = alert_of("legit_home")
    b = A.run_alert(aid, "v2_1", llm_factory=lambda t, **kw: make_llm("mock", t, hallucinate=True))
    assert b["ungrounded_dropped"], "invented claim must be dropped"
    assert all(r["field"] != "prior_chargebacks" for r in b["reasons"])
    ok, bad = validate([{"text": "x", "ref": "device:DEV-0001", "field": "linked_cards", "value": 99}],
                       {"device:DEV-0001": {"linked_cards": 1}})
    assert not ok and bad


def test_brief_is_always_pending_human_and_has_no_money_movement():
    b = A.run_alert(alert_of("card_testing"), "v2_1")
    assert b["status"] == "PENDING_ANALYST" and "analyst" in b["note"].lower()


def test_versions_really_differ_and_rollback_changes_behaviour(restore_active):
    hv = alert_of("high_value")
    b1, b2 = A.run_alert(hv, "v1"), A.run_alert(hv, "v2")      # v1 has no P6 cap, v2 does
    assert not any("high_value_cap" in r for r in b1["escalate_reasons"])
    assert b2["action"] == "escalate" and any("high_value_cap" in r for r in b2["escalate_reasons"])
    rm = alert_of("legit_risky_merchant")                      # v2 regression: declines a legit regular customer
    V.activate("v2", "test")
    assert A.run_alert(rm)["action"] == "decline"
    V.rollback("v1", "test regression")
    assert V.active_name() == "v1" and A.run_alert(rm)["action"] != "decline"
    V.activate("v2_1", "test hotfix")
    assert A.run_alert(rm)["action"] != "decline"


def test_fallback_on_llm_tool_and_retriever_failure():
    aid = alert_of("card_testing")
    b = A.run_alert(aid, "v2_1", simulate={"llm"})
    assert b["degraded"] and b["model"] == "rules-fallback" and b["action"] == "decline"
    b = A.run_alert(aid, "v2_1", simulate={"retriever"})
    assert b["degraded"] and b["model"] == "rules-fallback"
    b = A.run_alert(aid, "v2_1", simulate={"tool:get_device"})
    assert b["degraded"] and b["action"] in ("escalate", "decline")
    b = A.run_alert(alert_of("legit_home"), "v2_1", simulate={"tool:*"})    # alert system itself down -> fail safe
    assert b["degraded"] and b["action"] == "escalate"
    b = A.run_alert(alert_of("legit_home"), "v2_1", simulate={"timeout:get_device"})
    assert b["degraded"]


def test_router_policy_and_failover():
    routine = A.run_alert(alert_of("legit_home"), "v2_1")
    assert routine["router"]["first_tier"] == "small" and routine["model"] in ("mock-small", "mock-large")
    big = A.run_alert(alert_of("high_value"), "v2_1")
    assert big["router"]["first_tier"] == "large" and big["model"] == "mock-large"
    fo = A.run_alert(alert_of("high_value"), "v2_1", simulate={"llm:large"})
    assert fo["model"] == "mock-small" and fo["router"].get("failover_to") == "small" and not fo["degraded"]


def test_max_steps_bounds_the_loop():
    b = A.run_alert(alert_of("legit_home"), "v2_1", cfg_override={"params": {"max_steps": 1}})
    assert b["degraded"]  # cannot finish in 1 step -> falls back instead of looping


def test_escalate_is_machine_checkable():
    b = A.run_alert(alert_of("high_value"), "v2_1")
    assert b["action"] == "escalate" and any("high_value_cap" in r for r in b["escalate_reasons"])


def test_openrouter_message_conversion_and_parsing(monkeypatch):
    import httpx
    from copilot.llm import OpenRouterLLM, _to_openai_messages, LLMError
    msgs = [{"role": "user", "content": "alert"},
            {"role": "assistant", "content": [{"type": "text", "text": "go"}, {"type": "tool_use", "id": "t1", "name": "get_device", "input": {"device_id": "D"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "{}"}, {"type": "text", "text": "policy"}]}]
    o = _to_openai_messages("sys", msgs)
    assert [m["role"] for m in o] == ["system", "user", "assistant", "tool", "user"]
    assert o[2]["tool_calls"][0]["function"]["name"] == "get_device" and o[3]["tool_call_id"] == "t1"

    class R:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c", "function": {"name": "submit_brief", "arguments": "{\"p_fraud\": 0.1}"}}]}}],
                                "usage": {"prompt_tokens": 5, "completion_tokens": 2}}
    monkeypatch.setattr(httpx, "post", lambda *a, **k: R())
    out = OpenRouterLLM("small", api_key="x").step("sys", msgs, [{"name": "submit_brief", "description": "", "input_schema": {}}])
    assert out["tool_calls"][0]["input"] == {"p_fraud": 0.1} and out["usage"]["in"] == 5
    monkeypatch.setattr(httpx, "post", lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("down")))
    with pytest.raises(LLMError):
        OpenRouterLLM("small", api_key="x").step("sys", msgs, [])
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(LLMError):
        OpenRouterLLM("small")
