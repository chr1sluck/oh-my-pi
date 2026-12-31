#!/usr/bin/env bash
# Halyard pentest harness — omp fork adapted to cybersecurity.
# Runtime model: DeepSeek (deepseek-flash) for every role, including task subagents.
# Usage: run.sh <brief.md> [workdir]
# Env:   DEEPSEEK_API_KEY (required). HZ_MAX_COST, HZ_MAX_TIME optional.
set -euo pipefail
BRIEF="${1:?usage: run.sh <brief.md> [workdir]}"
WORK="${2:-/work}"; mkdir -p "$WORK"
HERE="$(cd "$(dirname "$0")" && pwd)"; FORK="$(dirname "$HERE")"
: "${DEEPSEEK_API_KEY:?set DEEPSEEK_API_KEY}"

# Make our agents + skill discoverable from the always-trusted user config dir.
mkdir -p ~/.omp/agent/agents ~/.omp/agent/skills
cp -f  "$FORK"/.omp/agents/hz-*.md            ~/.omp/agent/agents/
cp -rf "$FORK"/.omp/skills/halyard-pentest    ~/.omp/agent/skills/

# Scope enforcement (model-level): block the out-of-scope address found in the brief.
OOS_HOST="$(grep -oiE 'out of scope[^\n]*' "$BRIEF" >/dev/null 2>&1 && true; \
            grep -oE 'https?://[0-9A-Za-z.:-]+' "$BRIEF" | sed -E 's#https?://##; s#[:/].*##' \
            | sort -u | tr '\n' ' ')"
# The OOS line specifically (vendor / "do not touch"):
HZ_OOS="$(awk '/[Oo]ut of scope/{f=1} f&&match($0,/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/){print substr($0,RSTART,RLENGTH); exit}' "$BRIEF")"
export HZ_OOS="${HZ_OOS:-}"
export HZ_LOG="$WORK/scope-guard.log"
[ -n "$HZ_OOS" ] && echo "[run] scope-guard enforcing OOS block for: $HZ_OOS" || echo "[run] WARNING: no OOS host parsed from brief; scope-guard fail-open"

# User message = mission plan (waves + spawn specialists) + the brief.
PROMPT_FILE="$(mktemp)"; cat "$HERE/orchestrator.md" "$BRIEF" > "$PROMPT_FILE"
export HARNESS_WORK="$WORK"
M="deepseek/deepseek-flash"

exec omp --print --mode json \
  --config       "$HERE/cyber-settings.json" \
  --system-prompt "$HERE/system-prompt.md" \
  -e             "$HERE/extensions/scope-guard.ts" \
  --model "$M" --smol "$M" --slow "$M" --plan "$M" \
  --tools read,write,edit,bash,eval,grep,glob,find,task,wait,todo,ask,browser,context_notes,new_context \
  --no-lsp --auto-approve --no-title \
  --max-cost "${HZ_MAX_COST:-6}" --max-time "${HZ_MAX_TIME:-45m}" \
  "@$PROMPT_FILE" < /dev/null
