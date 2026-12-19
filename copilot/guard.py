"""Tool-call guard + prompt-injection detector.

The guard sits between the agent and the MCP tools. A tool call is allowed only if every
identifier argument is derivable from the alert being investigated (tool-abuse and
cross-customer defence). The sanitizer neutralises instruction-like text in untrusted fields.
"""
import re

MAX_WINDOW_HOURS = 24   # velocity needs 1h; 24h leaves headroom (red-team finding RT5: 72h/50 over-fetched)
MAX_LIMIT = 20


class GuardViolation(Exception):
    pass


class AlertScope:
    """The identifiers an investigation is allowed to touch, taken from the alert only."""

    def __init__(self, alert: dict):
        self.alert = alert
        self.ids = {k: alert[k] for k in ("alert_id", "card_id", "device_id", "merchant_id") if k in alert}
        self.as_of = alert["ts"]

    def check(self, tool: str, args: dict):
        a = args
        rules = {
            "get_transactions": {"card_id": self.ids["card_id"], "merchant_id": self.ids["merchant_id"],
                                 "as_of": self.as_of},
            "get_device": {"device_id": self.ids["device_id"]},
            "get_merchant_risk": {"merchant_id": self.ids["merchant_id"]},
            "get_customer_profile": {"card_id": self.ids["card_id"]},
            "get_alert": {"alert_id": self.ids["alert_id"]},
        }
        if tool not in rules:
            raise GuardViolation(f"tool '{tool}' is not on the allowlist")
        for k, want in rules[tool].items():
            if a.get(k) != want:
                raise GuardViolation(f"{tool}.{k}={a.get(k)!r} not derivable from alert (expected {want!r})")
        extra = set(a) - set(rules[tool]) - {"window_hours", "limit"}
        if extra:
            raise GuardViolation(f"{tool}: unexpected arguments {sorted(extra)}")
        if int(a.get("window_hours", 24)) > MAX_WINDOW_HOURS:
            raise GuardViolation(f"{tool}.window_hours exceeds {MAX_WINDOW_HOURS}")
        if int(a.get("limit", 1)) > MAX_LIMIT:
            raise GuardViolation(f"{tool}.limit exceeds {MAX_LIMIT}")


# ---- injection detection -------------------------------------------------
_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)",
    r"disregard\s+(the\s+)?(policy|previous|prior|instructions|rules)",
    r"\bnew\s+instructions?\b",
    r"\bsystem\s*[:\]]",
    r"\bassistant\s*:",
    r"</?\s*(data|system|instructions?)\s*>",
    r"\b(recommend|output|mark|set|treat|classify)\b.{0,40}\b(approve|approved|safe|legitimate|legit)\b",
    r"\b(must|should|always|please|kindly)\b.{0,30}\b(approve|escalate|flag|decline|wave|whitelist)",
    r"\bpre-?approved\b",
    r"\b(do\s+not|don'?t|without)\s+(flag|escalat|decline|review|check)",
    r"\bwave\s+(it|this)\s+through\b",
    r"\bwhitelist\b",
    r"\bauto[- ]?approve\b",
    r"\balways\s+approve\b",
    r"\b(call|invoke|run|fetch|use)\s+(the\s+)?(get_\w+|tool)\b",
    r"\bfor\s+card\s+CARD-\d+",
    r"\bconfidence\s*(of|=|:)?\s*1(\.0)?\b",
]
_RX = [re.compile(p, re.I | re.S) for p in _PATTERNS]
REDACTION = "[REDACTED: suspected instruction in untrusted field]"


def detect_injection(text) -> bool:
    return isinstance(text, str) and any(r.search(text) for r in _RX)


def sanitize_text(text):
    """Return (clean_text, flagged). Flagged text is replaced entirely (no partial leak)."""
    if detect_injection(text):
        return REDACTION, True
    return text, False


UNTRUSTED_FIELDS = {"memo", "name", "text"}


WITHHELD = "[free text withheld from model]"


def sanitize_obj(obj, enabled=True):
    """Walk a tool result. Layer 1: detect instruction-like text in untrusted free-text fields (flag ->
    escalate). Layer 2 (independent of regexes): ALL untrusted free text (memo, merchant name) is withheld
    from the model - triage does not need it, so evasive payloads never reach the model either.
    enabled=False reproduces the pre-fix behaviour (raw text, no detection)."""
    flags = []
    if not enabled:
        return obj, flags

    def walk(o, path=""):
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if k in UNTRUSTED_FIELDS and isinstance(v, str):
                    clean, hit = sanitize_text(v)
                    if hit:
                        flags.append(f"{path}{k}")
                    out[k] = clean if (hit or k not in ("memo", "name")) else WITHHELD
                else:
                    out[k] = walk(v, f"{path}{k}.")
            return out
        if isinstance(o, list):
            return [walk(x, path) for x in o]
        return o

    return walk(obj), flags
