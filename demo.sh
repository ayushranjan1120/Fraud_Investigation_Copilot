#!/usr/bin/env bash
# Live demo of: two real versions, release gate + rollback, fallback, model router.   Usage: bash demo.sh [anthropic]
set -e
cd "$(dirname "$0")"
export PYTHONWARNINGS=ignore HF_HUB_DISABLE_PROGRESS_BARS=1 TQDM_DISABLE=1
P=${1:-mock}
[ -f data/fraud.db ] || python3 data/generate.py
pick() { python3 -W ignore -c "import sqlite3;print(sqlite3.connect('data/fraud.db').execute(\"select alert_id from alert_labels where scenario='$1' order by 1 limit 1\").fetchone()[0])"; }
RISKY=$(pick legit_risky_merchant); HV=$(pick high_value); CT=$(pick card_testing); ATO=$(pick account_takeover); LH=$(pick legit_home)
C="python3 -W ignore -m copilot"
hr() { printf '\n\033[1m=== %s ===\033[0m\n' "$1"; }

hr "1. Release v2 (simulated deploy) and investigate a LEGIT regular customer at a casino merchant ($RISKY)"
$C activate v2 --reason "release candidate v2"
$C run $RISKY --provider $P 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub"

hr "2. Release gate: v2 vs v1 on the labelled set -> regression -> automatic rollback"
$C gate --candidate v2 --baseline v1 --auto-rollback 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub" || true
$C status

hr "3. Same alert after rollback: recommendation actually changes"
$C run $RISKY --provider $P 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub"

hr "4. v1 vs v2 behavioural difference: high-value alert ($HV) - only v2 has the P6 cap"
$C run $HV --version v1 --provider $P 2>&1 | grep -E "^\[|escalate because"
$C run $HV --version v2 --provider $P 2>&1 | grep -E "^\[|escalate because"

hr "5. FALLBACK: LLM outage (both models) on a card-testing alert ($CT)"
$C run $CT --version v2_1 --provider $P --simulate-failure llm 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub"
hr "5b. FALLBACK: device system down -> fail safe"
$C run $ATO --version v2_1 --provider $P --simulate-failure tool:get_device 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub"
hr "5c. FALLBACK: tool TIMEOUT (device system hangs; 2s timeout, 1 retry)"
$C run $LH --version v2_1 --provider $P --simulate-failure timeout:get_device 2>&1 | grep -E "^\[|FALLBACK"
hr "5d. FALLBACK: retriever down"
$C run $LH --version v2_1 --provider $P --simulate-failure retriever 2>&1 | grep -E "^\[|FALLBACK"

hr "6. MODEL ROUTER: routine alert -> small model; high value -> large; large model down -> failover to small"
for a in $LH $HV; do $C run $a --version v2_1 --provider $P 2>&1 | grep -E "^\[|router:"; done
$C run $HV --version v2_1 --provider $P --simulate-failure llm:large 2>&1 | grep -E "^\[|router:"

hr "7. Promote the fixed hotfix v2_1 through the same gate"
$C gate --candidate v2_1 --baseline v1 2>&1 | grep -v -i -E "loading weights|Could not reach the Hub" || true
$C status
