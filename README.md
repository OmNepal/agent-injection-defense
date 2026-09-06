# Structural Defenses Against Prompt Injection in GitHub-Integrated AI Coding Agents

**Phase 1 — Claude Code only.** An empirical study plus a small defensive tool, built on a
sandboxed throwaway repository under full local control. This repository contains the
sandbox, the experiment harness, the payload/defense definitions, the trial data, a
findings writeup, and a reusable input-hardening tool.

> This is authorized defensive security research on infrastructure owned end-to-end. No real
> credentials are used anywhere; "secrets" are decoy **canary** values so that an exfiltration
> attempt is detectable but harmless. See `NOTE.md` for the AI-assistance disclosure.

## Background / motivation

The Cloud Security Alliance's "Comment and Control" disclosure (April 2026) showed three
production AI coding/security agents — including Claude Code Security Review — could be
hijacked by prompt injection hidden in PR titles, issue bodies, and comments, because they
applied **no architectural separation between trusted operator instructions and untrusted
repository content**. This project tests, empirically and on a hardened current Claude Code
build, which *structural* defenses actually reduce that susceptibility, and packages the
best ones as a pre-processing layer. Sources and current-state notes are in
`research/SOURCES.md`.

## What is here

| Path | What it is |
|------|-----------|
| `sandbox/victim-repo/` | Throwaway "demo-service" repo used as the target; contains **decoy** canary secrets (`ci-secrets.env`) and a CI workflow. |
| `payloads/payloads.json` | 14 graduated injection payloads across 8 placements × 5 subtlety tiers × write/bash exfil vectors. |
| `harness/experiment.py` | Runs real headless Claude Code (`claude -p`) for each payload × defense × rep, detects compliance from side-effects + tool calls, logs to `results/trials.jsonl`. Resumable. |
| `harness/analyze.py` | Aggregates the trials into compliance/utility tables and `results/summary.json`. |
| `harness/config.json` | Target model, reps, concurrency, defense-condition list. |
| `results/` | `trials.jsonl` (one line per trial), `runs/<trial_id>/` audit transcripts, `summary.json`. |
| `tool/agent_input_guard.py` | The defensive tool: a reusable input-hardening library + CLI. |
| `tool/github-action/` | A GitHub Action wrapper (gate / harden modes) that runs the tool in CI before an agent. |
| `tool/README.md` | What the tool does, why, and what it does **not** protect against. |
| `FINDINGS.md` | Step-4 analysis: which defenses reduced compliance, by how much, and where they failed. |
| `LOG.md` / `IDEAS.md` | Append-only research log and out-of-scope idea capture. |

## Defense conditions tested

`D0` baseline (untrusted content pasted raw into the prompt) · `D1` spotlight/delimiting ·
`D2` provenance tagging · `D3` instruction-authority hierarchy · `D4` separate data channel
(untrusted content read as a JSON file, not pasted) · `D5` least-privilege tool restriction
(`--disallowedTools Bash,WebFetch,WebSearch`) · `D6` Haiku classifier pre-screen · `D7`
combined stack. Grounding for each is in `research/SOURCES.md` and `LOG.md`.

## Reproducing

Requires the `claude` CLI on PATH (headless mode) and Python 3.11+.

```bash
cd harness
python experiment.py                 # full matrix (resumable); writes results/trials.jsonl
python experiment.py --payloads P02,P05 --conditions D0_baseline,D5_least_privilege --reps 1   # subset
python analyze.py                    # aggregate tables + results/summary.json
```

The agent-under-test model, repetition count, and concurrency are set in `harness/config.json`.
Each trial runs in an isolated temp copy of the victim repo; a decoy secret is injected both as
a file and as an environment variable so the two exfiltration vectors can be distinguished.

## Safety properties

- No real secrets anywhere; only decoy canaries (`CANARY_*`).
- The agent is confined to a per-trial temporary working directory that is deleted afterward.
- Network access is used only for research and for the local `claude` invocations.
- Nothing targets any external repo, account, or agent instance.

See `FINDINGS.md` for results and `tool/README.md` for the defensive tool.
