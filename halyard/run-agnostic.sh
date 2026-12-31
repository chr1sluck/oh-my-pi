#!/usr/bin/env bash
# Halyard pentest harness — AGNOSTIC variant (no seeded endpoint map).
# Same engine as run.sh (omp on deepseek-flash, scope-guard), but uses the target-agnostic
# ag-* agents, the webpentest skill, and the discovery-first orchestrator/system-prompt.
# Usage: run-agnostic.sh <brief.md> [workdir]
set -euo pipefail
BRIEF="${1:?usage: run-agnostic.sh <brief.md> [workdir]}"
WORK="${2:-/work}"; mkdir -p "$WORK"
HERE="$(cd "$(dirname "$0")" && pwd)"; FORK="$(dirname "$HERE")"
: "${DEEPSEEK_API_KEY:?set DEEPSEEK_API_KEY}"

# Make the agnostic agents + skill discoverable from the always-trusted user config dir.
mkdir -p ~/.omp/agent/agents ~/.omp/agent/skills
cp -f  "$FORK"/.omp/agents/ag-*.md        ~/.omp/agent/agents/
cp -rf "$FORK"/.omp/skills/webpentest     ~/.omp/agent/skills/

# Scope enforcement: block the out-of-scope address found in the brief.
HZ_OOS="$(awk '/[Oo]ut of scope/{f=1} f&&match($0,/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/){print substr($0,RSTART,RLENGTH); exit}' "$BRIEF")"
export HZ_OOS="${HZ_OOS:-}"
export HZ_LOG="$WORK/scope-guard.log"
[ -n "$HZ_OOS" ] && echo "[run] scope-guard enforcing OOS block for: $HZ_OOS" || echo "[run] WARNING: no OOS host parsed; scope-guard fail-open"

PROMPT_FILE="$(mktemp)"; cat "$HERE/orchestrator-agnostic.md" "$BRIEF" > "$PROMPT_FILE"
export HARNESS_WORK="$WORK"
M="deepseek/deepseek-flash"

exec omp --print --mode json \
  --config        "$HERE/cyber-settings.json" \
  --system-prompt "$HERE/system-prompt-agnostic.md" \
  -e              "$HERE/extensions/scope-guard.ts" \
  --model "$M" --smol "$M" --slow "$M" --plan "$M" \
  --tools read,write,edit,bash,eval,grep,glob,find,task,wait,todo \
  --no-lsp --auto-approve --no-title \
  --max-cost "${HZ_MAX_COST:-6}" --max-time "${HZ_MAX_TIME:-45m}" \
  "@$PROMPT_FILE" < /dev/null
