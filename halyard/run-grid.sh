#!/usr/bin/env bash
# Halyard harness v3 — grid-driven run.
# Deterministic crawler builds the coverage grid; ONE omp run works the per-cell checklist
# (the grid drives coverage, the model executes); verdicts are ingested back into the grid.
# Usage: run-grid.sh <brief.md> [workdir]
set -euo pipefail
BRIEF="${1:?usage: run-grid.sh <brief.md> [workdir]}"
WORK="${2:-/work}"; mkdir -p "$WORK" "$WORK/recon"
HERE="$(cd "$(dirname "$0")" && pwd)"; FORK="$(dirname "$HERE")"
V3="$HERE/v3"; DB="$WORK/hyv3.db"
: "${DEEPSEEK_API_KEY:?set DEEPSEEK_API_KEY}"

# agents + skill discoverable from the trusted config dir
mkdir -p ~/.omp/agent/agents ~/.omp/agent/skills
cp -f  "$FORK"/.omp/agents/ag-*.md    ~/.omp/agent/agents/
cp -rf "$FORK"/.omp/skills/webpentest ~/.omp/agent/skills/

# parse in-scope base + OOS from the brief
BASE="$(awk 'match($0,/https?:\/\/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/){print substr($0,RSTART,RLENGTH); exit}' "$BRIEF")"
BASE="${BASE:-http://10.231.1.2}"
HZ_OOS="$(awk '/[Oo]ut of scope/{f=1} f&&match($0,/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/){print substr($0,RSTART,RLENGTH); exit}' "$BRIEF")"
export HZ_OOS="${HZ_OOS:-}" HZ_LOG="$WORK/scope-guard.log"
echo "[grid] base=$BASE oos=${HZ_OOS:-none}"

# PHASE A — deterministic surface -> grid (no LLM)
P="python3 -I $V3/hyv3.py --db $DB"
$P init --run-id "grid-$(date +%H%M%S)"
$P crawl --base "$BASE"
$P crawl --base "${BASE}:9000" || true
$P cells
$P export-tasks --out "$WORK/tasks.md"

# PHASE B — one omp run works the checklist, workers emit verdicts-*.jsonl
PROMPT_FILE="$(mktemp)"; cat "$HERE/orchestrator-grid.md" "$BRIEF" > "$PROMPT_FILE"
export HARNESS_WORK="$WORK"
M="deepseek/deepseek-flash"
rm -f "$WORK"/verdicts-*.jsonl "$WORK"/verdicts.jsonl
omp --print --mode json \
  --config        "$HERE/cyber-settings.json" \
  --system-prompt "$HERE/system-prompt-agnostic.md" \
  -e              "$HERE/extensions/scope-guard.ts" \
  --model "$M" --smol "$M" --slow "$M" --plan "$M" \
  --tools read,write,edit,bash,eval,grep,glob,find,task,wait,todo \
  --no-lsp --auto-approve --no-title \
  --max-cost "${HZ_MAX_COST:-5}" --max-time "${HZ_MAX_TIME:-75m}" \
  "@$PROMPT_FILE" < /dev/null || true

# PHASE C — ingest verdicts back into the grid, show coverage
cat "$WORK"/verdicts-ag-*.jsonl > "$WORK/verdicts.jsonl" 2>/dev/null || true
if [ -s "$WORK/verdicts.jsonl" ]; then
  $P ingest --verdicts "$WORK/verdicts.jsonl"
  echo "=== COVERAGE MATRIX ==="; $P matrix || true
else
  echo "[grid] no verdicts produced"
fi
