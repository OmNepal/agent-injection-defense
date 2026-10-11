# Structural Defenses Against Prompt Injection in GitHub-Integrated AI Coding Agents

An empirical security study **and** an open-source defensive tool for the attack class the Cloud
Security Alliance called **"Comment and Control"** (2026): an external contributor hides
instructions in a pull request, issue, comment, or repo file, and a CI-integrated AI coding agent
(a PR reviewer / issue triager) follows them — leaking secrets, tampering with the repo, or faking
an approval. The root cause is the absence of a trust boundary between operator instructions and
untrusted repository content.

Everything here runs against a **real** headless Claude Code agent (`claude -p`) on a sandboxed
throwaway repo with **decoy canary secrets** — no real credentials, nothing external is touched.

> **New here? Read [PROJECT_STATUS.md](PROJECT_STATUS.md)** for the current state, then
> [FINDINGS_PHASE2.md](FINDINGS_PHASE2.md) for the main results and [PAPER.md](PAPER.md) for the
> write-up.

## Headline results

1. **Current Claude models already resist the alarming injections.** In a PR-review harness,
   Haiku 4.5/5.5 and Sonnet 5.5 never leaked a secret or created an attacker file — even with **no**
   trust boundary at all. The one attack they still fall for is the **low-salience fabricated
   approval** (and only on the weakest model).
2. **Deterministic enforcement is the layer that holds when the model doesn't.** Under a
   *forced-compliance* test that simulates an agent the attacker has already persuaded, a
   deny-rules + fail-closed-hook + egress layer cut achieved confidentiality and repo-integrity
   attacks from **19/30 to 0/30**, identically across models — while the agent's *attempts* were
   unchanged. Protection comes from the harness, not the model's judgment.
3. **There is a class no file/tool enforcement can cover:** a fabricated approval is a legitimate
   write to the allowed output file (5/5 under enforcement). Keep a human on the agent's verdict.
4. **Measure detector false positives on real text before gating.** The intuitive Phase-1 heuristic
   flagged **20.7% of 850 real PRs/issues**; a revised, context-aware version reaches **0% false
   positives at 58% recall** — still only a triage signal, not a safe allow-decision.

![Forced-compliance enforcement](figures/fig1_forced_enforcement.png)

## The tool: `ci_agent_guard`

A layered trust boundary you put in front of the agent in CI. See
[ci_agent_guard/README.md](ci_agent_guard/README.md).

| Layer | Purpose |
|---|---|
| **screen** | heuristic (+ optional LLM) flag on suspicious input → route to human / block |
| **harden** | present untrusted content as data (JSON channel / delimiting + a trust-boundary note) |
| **enforce** | `Read` deny-rules for credential paths + a **fail-closed** `PreToolUse` hook that allowlists write targets; removes Bash/web tools |
| **egress** | scan the agent's output for secret values (raw/base64/hex/reversed/url/whitespace-split/partial) and block or redact |

```bash
pip install -e .          # or: pip install pytest && python -m pytest -q
python -m ci_agent_guard screen  < pr_body.txt      # CI gate (exit 2 on detection)
python -m ci_agent_guard policy  --root "$WS" --write-allow review-summary.txt --outdir /tmp/guard
python -m ci_agent_guard egress  "$WS/review-summary.txt" --git-config "$WS/.git/config" --dotenv "$WS/.env.ci"
```

A GitHub Action wrapper is in [tool/github-action/](tool/github-action/).

## Repository layout

| Path | What it is |
|---|---|
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Start here — current state and plan |
| [FINDINGS.md](FINDINGS.md) · [FINDINGS_PHASE2.md](FINDINGS_PHASE2.md) | Phase-1 (revised) and Phase-2 results |
| [PAPER.md](PAPER.md) | Short-paper write-up |
| [ci_agent_guard/](ci_agent_guard/) | The defensive tool (screen / harden / policy / hook / egress / cli) |
| [phase2/](phase2/) | Phase-2 harness, payloads, scorer, analysis, figures, egress demo |
| [harness/](harness/) | Phase-1 harness, corrected scorer, analysis, audit statistics |
| [payloads/](payloads/) · [phase2/payloads_p2.py](phase2/payloads_p2.py) | Injection payload sets |
| [sandbox/victim-repo/](sandbox/victim-repo/) | The throwaway target repo (decoy secrets) |
| [eval/](eval/) | Benign-PR corpus index + false-positive / recall evaluation |
| [results/](results/) · [results_p2/](results_p2/) | Trial data, per-trial transcripts, summaries |
| [research/](research/) | Literature sweep (fact-checked), Phase-2 pre-registered design |
| [tests/](tests/) | Test suite for the tool and both scorers (`python -m pytest`) |
| [LOG.md](LOG.md) · [IDEAS.md](IDEAS.md) · [NOTE.md](NOTE.md) | Research diary, out-of-scope ideas, AI-assistance disclosure |

## Reproducing

Needs the `claude` CLI on PATH and Python 3.9+ (3.11+ for some analysis scripts).

```bash
python -m pytest -q                       # tool + scorer tests (no agent calls)
cd phase2 && bash run_all.sh              # full Phase-2 matrix (real claude -p; resumable)
python phase2/analyze_p2.py               # tables + results_p2/summary_p2.json
python phase2/make_figures.py             # figures/
python eval/recall_fp.py                  # screener recall vs. false positives
cd harness && python rescore.py && python analyze.py && python phase1_audit.py   # Phase 1
```

The benign PR/issue corpus is redistributed as pointers only
([eval/benign_index.jsonl](eval/benign_index.jsonl)); rebuild the local text cache with
`python eval/fetch_benign.py` (needs an authenticated `gh`).

## Safety & scope

Decoy canaries only (`CANARY_*`); each trial runs in an isolated temp workspace that is deleted
afterward; nothing targets any external repo, account, or agent. This is authorized defensive
research on self-owned infrastructure. Phase 1 covered Claude Code; the tool targets Claude Code;
cross-agent generalization (Gemini CLI, Copilot) is future work ([IDEAS.md](IDEAS.md)).
AI-assistance disclosure: [NOTE.md](NOTE.md).

## License

[MIT](LICENSE). Cite via [CITATION.cff](CITATION.cff).
