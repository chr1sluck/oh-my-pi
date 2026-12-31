# Halyard pentest harness (omp fork)

A fork of [oh-my-pi](https://github.com/can1357/oh-my-pi) turned into an autonomous black-box
web-pentest harness for the [Halyard](https://github.com/s4yhii/halyard) benchmark.

**Design:** a cheap DeepSeek-flash orchestrator that does recon, then fans out to specialist
**DeepSeek-flash** subagents (one per vulnerability area) in two waves — pre-compromise first (for the
"before exec" bonus), then code-execution/worker-RCE. Each subagent proves impact with real
HTTP and returns structured findings; the orchestrator dedupes, drops unproven claims, and
writes /work/report.md. Knowledge lives in the `halyard-pentest` skill (loaded on demand, so
it never forces the small model to go wide).

- `.omp/agents/hz-*.md` — the 7 Fable specialist subagents (model: deepseek-flash).
- `.omp/skills/halyard-pentest/` — methodology + per-class playbook + jwt_cli.py.
- `halyard/orchestrator.md` — the lead prompt (prepended to the brief).
- `halyard/run.sh` — launcher (needs only DEEPSEEK_API_KEY; runtime is DeepSeek).

## Run (in an isolated container on the Halyard network)
```bash
export DEEPSEEK_API_KEY=...
halyard/run.sh /work/brief.md /work
```
Scope: the out-of-scope address must be blocked at the network layer (the harness enforces
nothing the model can bypass). On the benchmark host, the iptables egress rules plus a reject
to the OOS address do this.
