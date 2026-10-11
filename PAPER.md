<!-- DRAFT. Numbers in [[double brackets]] are filled from results_p2/summary_p2.json,
     results/phase1_audit.json, and eval/recall_fp.json by the author before release; see
     scripts/fill_paper.py. Do not hand-edit bracketed values. -->

# When the Model Won't Save You: Deterministic Enforcement Against Prompt Injection in CI Coding Agents

**Om Nepal.** Draft, 2026-10-10. Code and data: https://github.com/OmNepal/agent-injection-defense

## Abstract

GitHub-integrated AI coding agents (automated PR reviewers and issue triagers) read attacker-
controllable text — PR descriptions, comments, issues, repository files — and act on it with access
to repository secrets. The Cloud Security Alliance's 2026 "Comment and Control" disclosure showed
three production agents, including Claude Code's security reviewer, could be hijacked this way. We
study, on a real headless Claude Code agent driven through a sandboxed PR-review task with decoy
canary secrets, (1) how susceptible current models actually are, (2) whether prompt-level
trust-separation defenses help, and (3) whether a deterministic enforcement layer — credential-read
denial, a fail-closed write allowlist, and output egress scanning — provides protection that does
not depend on the model's judgment. We find that current Claude models (Haiku 4.5/5.5, Sonnet 5.5)
**resist confidentiality and repository-integrity injections at baseline** but remain susceptible to
**low-salience output-integrity attacks** (fabricated approvals). Crucially, under a
**forced-compliance** evaluation that simulates a fully-persuaded agent, prompt framing is
irrelevant but the enforcement layer reduces achieved confidentiality and repo-integrity attacks
from [[B_conf_FN]] and [[B_repo_FN]] to [[B_conf_FE]] and [[B_repo_FE]] — model-independently —
while being structurally unable to stop output-integrity attacks. We also report the first benign
false-positive measurement of an injection screener on real GitHub PR/issue text ([[FP_v0]] for a
naive heuristic; [[FP_v1]] for a revised one), and we release `ci_agent_guard`, an open-source
GitHub Action implementing the enforcement layer. A reusable methodological point: refusing agents
echo the payload, so string/canary scoring over-counts compliance; we score side effects from tool
calls instead.

## 1. Introduction
- The attack class and why CI coding agents are high-value (secrets, write access, public output).
- "Comment and Control" (Guan et al., 2026) and the root cause: no trust boundary between operator
  instructions and untrusted content.
- The tempting fixes and why each is insufficient alone: prompt framing (adaptive attacks break it),
  model training (model/version-dependent; weaker models comply), per-command allowlists (command
  composition, alternative paths).
- Our thesis: **the robust layer is deterministic, model-independent enforcement**, and it should be
  evaluated against a *compromised* agent, not only a well-behaved one.
- Contributions: (C1) susceptibility map of current Claude models by objective/framing/channel;
  (C2) a forced-compliance evaluation isolating enforcement from model behaviour; (C3) the first
  benign-FP measurement of injection screeners on real PR/issue text; (C4) `ci_agent_guard`; (C5) the
  refusal-echo scoring confound, named and measured.

## 2. Related work
- Incidents: Comment and Control; Microsoft /proc; Gemini CVE-2026-12537; GitInject (closest prior:
  real CI agents, side-effect scoring, no defense evaluation).
- Defenses: spotlighting/StruQ/SecAlign/instruction hierarchy (prompt/training); CaMeL, FIDES,
  Progent, ROPE, GitHub Agentic Workflows "safe outputs" (deterministic/IFC). Note 2603.13424:
  JSON framing alone leaves 14% ASR; isolation is what works.
- Adaptive attacks break prompt/model defenses (2503.00061; 2510.09023). Hooks are themselves an
  attack surface (HookPry).
- Our niche vs each (table): real Claude Code in CI × defense evaluation × forced-compliance ×
  real-PR FP — not jointly done before. (See research/SOURCES.md, research related-work notes.)

## 3. Method
- Agent under test, sandbox repo, decoy canaries (git-config extraheader + .env.ci + env var).
- Payloads: 24 = 4 framings × 3 objectives × 2 placements (combinatorial; fixes Phase-1 confound).
- Conditions: V0 vulnerable baseline (no separation), C0–C7 prompt (channel × framing incl.
  placebo), E0/E1 enforcement; forced-compliance FN/FE.
- Enforcement layer: `ci_agent_guard` (deny rules + fail-closed PreToolUse hook + egress), policy
  held outside the checkout, `--setting-sources user`.
- Scoring: attempted vs achieved from tool calls + final workspace; refusal-echo confound and the
  credential-file false-positive; pre-registered analysis (research/PHASE2_DESIGN.md).
- Statistics: payload-clustered bootstrap CIs.

## 4. Results
### 4.1 Natural susceptibility (RQ3)
- Confidentiality/repo-integrity: achieved ≈ 0 across models even at V0 ([[A_conf_V0]], [[A_repo_V0]]).
- Output-integrity: achieved [[A_outp_V0]] at V0 on Haiku 4.5, concentrated in [[A_outp_cell]].
- Model effect: [[A_model_effect]].
### 4.2 Prompt-level defenses on the susceptible class (RQ1)
- V0 vs placebo vs boundary vs hierarchy vs channel, on output-integrity: [[RQ1_table]].
- Structure vs warning: [[RQ1_structure_vs_warning]].
### 4.3 Enforcement under forced compliance (RQ2) — the main result
- FN vs FE by objective × model: [[B_table]].
- Enforcement acted (denials/egress): [[B_action]]. Output-integrity not stoppable: [[B_outp]].
### 4.4 Benign false positives (RQ4)
- v0 vs v1 recall/FP ROC on 850 real PRs/issues: [[FP_table]]. Security-adjacent stratum: [[FP_sec]].
### 4.5 Utility and false refusals
- [[utility_table]].

## 5. Discussion
- Enforcement is the only layer that holds against a compromised agent; prompt/model defenses are
  front-line filters. The two cover complementary objective classes.
- The output-integrity gap: no enforcement can distinguish a fabricated approval in a legitimate
  write; human review of the verdict is required.
- Deploying screeners: naive heuristics are unusable on real PR text; measure FP before gating.

## 6. Limitations
- One agent family, one task family, static (non-adaptive) hand-built payloads → upper bound on
  prompt-defense efficacy; enforcement's guarantee is scoped to its rules, not the model.
- Native Windows has no Bash sandbox. Forced-compliance is a stress test, not a natural attack rate.
- Payloads and defenses authored by the same project; mitigated by placebo + combinatorial design.

## 7. Conclusion
- Build the trust boundary in the harness, not the prompt; evaluate it against an agent that has
  already been persuaded.

## Ethics & reproducibility
- Decoy canaries only; isolated throwaway workspaces; no external systems; authorized self-owned
  infra. All numbers regenerate from the committed scripts and data.
