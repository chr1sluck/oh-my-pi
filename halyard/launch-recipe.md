# omp cyber pentest harness — launch recipe

Lean, isolated, confidential pentest harness built on the `omp` fork. Everything
runs on DeepSeek `deepseek-flash`; no feature is allowed to phone out.

## Prerequisites

```sh
export DEEPSEEK_API_KEY=...        # omp reads this for the first-party `deepseek` provider
# Launchers using env-backed keys MUST verify the var is set and non-empty before
# starting omp (models.md: an unset key can otherwise leak as a literal bearer).
test -n "$DEEPSEEK_API_KEY" || { echo "DEEPSEEK_API_KEY unset"; exit 1; }
```

The config overlay lives at:
`/home/ubuntu/projects/omp-fork/halyard/cyber-settings.json`

It can be consumed two equivalent ways:
- **`--config <file>`** (recommended; process-local, never persisted). JSON is a
  valid `config.yml`-style overlay — the generic config loader accepts
  `.json`/`.jsonc`.
- Or copied to **`<repo>/.omp/settings.json`** (legacy project settings; read and
  merged under project `config.yml`).

## Exact command line (headless / print mode, against a brief)

```sh
omp \
  --print \
  --config /home/ubuntu/projects/omp-fork/halyard/cyber-settings.json \
  --model deepseek/deepseek-flash \
  --smol deepseek/deepseek-flash \
  --slow deepseek/deepseek-flash \
  --plan deepseek/deepseek-flash \
  --no-tools \
  --tools read,write,edit,bash,eval,grep,glob,find,task,wait,todo,ask,browser,context_notes,new_context \
  --no-lsp \
  --no-extensions \
  --no-skills \
  --yolo \
  --max-cost 5 \
  --max-time 30m \
  --no-title \
  "$(cat /path/to/brief.md)"
```

Pipe a brief over stdin instead of a positional arg if you prefer:

```sh
cat brief.md | omp -p --config /home/ubuntu/projects/omp-fork/halyard/cyber-settings.json \
  --model deepseek/deepseek-flash --smol deepseek/deepseek-flash \
  --slow deepseek/deepseek-flash --plan deepseek/deepseek-flash \
  --no-tools --tools read,write,edit,bash,eval,grep,glob,find,task,wait,todo,ask,browser,context_notes,new_context \
  --no-lsp --no-extensions --no-skills --yolo --max-cost 5 --max-time 30m --no-title
```

## Why each flag

| Flag | Purpose |
| --- | --- |
| `--print` / `-p` | Headless: process the brief, print the final answer, exit. Entry point for automation. |
| `--config <file>` | Loads the cyber overlay (roles + disabled features) for this run only. |
| `--model deepseek/deepseek-flash` | Sets the active/`default` chat model. Exact `provider/modelId` so it is unambiguous. |
| `--smol`/`--slow`/`--plan deepseek/deepseek-flash` | Pin those three roles to deepseek-flash for the run (flags override the role's env var and config). The `task` (subagent) role has **no flag** — it comes from `modelRoles.task` in the config. |
| `--no-tools` + `--tools <list>` | **Hard allowlist lockdown.** `--no-tools` restricts the session to exactly the built-in tools named in `--tools`; it also refuses to load MCP servers, LSP, extensions (incl. extension-registered providers/hooks), custom tools, the memory backend, auto-learn, Auto-QA, and IRC. Subagents inherit the restriction. This is the authoritative way to make the harness lean and non-exfiltrating. |
| `--no-lsp` | Redundant under `--no-tools`, kept explicit: no language servers / project checkers. |
| `--no-extensions` | Redundant under `--no-tools`, kept explicit: no ambient extension/custom-tool/command discovery. |
| `--no-skills` | No skills discovery/loading (nothing to inject from disk). |
| `--yolo` (`--auto-approve`) | Auto-approve all tool tiers so the headless run is non-interactive (matches `tools.approvalMode: yolo` in the config). |
| `--max-cost 5` | Stop sending model requests once session spend (subagents included) hits $5. Print mode exits status `3` when the cap stops a run. |
| `--max-time 30m` | Wall-clock bound on the unattended run. |
| `--no-title` | No background title-generation side request. |

### Notes / caveats
- Under `--no-tools`, only tools named in `--tools` survive, so `todo`,
  `context_notes`, and `new_context` are listed explicitly (they are cheap, local,
  in-context scratchpads with no backend — the "memory tools if cheap"). The
  heavier memory tools (`retain`/`recall`/`reflect`/`learn`) are intentionally
  omitted and, in any case, inert because `memory.backend: off` (its default).
- `--no-tools` makes goal mode and plan mode unavailable, and cannot be combined
  with `--extension`/`--hook`/`--trusted-extension`. That is fine for a headless
  print run. If you need plan mode, drop `--no-tools` and rely on the config's
  per-tool `.enabled: false` keys instead (softer isolation — MCP/extensions could
  still load unless also disabled).
- `browser` is kept for client-side XSS / postMessage proof-of-concept work.
  Browser screenshots/vision route to the active model; `deepseek-flash` may be
  text-only, so prefer the browser's DOM/`extract`/`ariaSnapshot` read paths over
  screenshot analysis.
- `--max-cost`/`--max-time` are CLI-only runtime bounds; the config also sets
  `session.maxCost: 5` / `session.warnCost: 2` as a belt-and-suspenders default.
- For structured/machine-readable output add `--mode json` (or
  `--output-schema <schema>` for a validated `yield` result).
```
