<!-- Draft write-up. Every number here is reproduced from the committed data by the scripts named in
     FINDINGS_PHASE2.md (results_p2/summary_p2.json, eval/recall_fp.json, phase2/egress_demo.json) and
     FINDINGS.md (results/phase1_audit.json). This is a working draft, not a submitted paper. -->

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
from **19/30 to 0/30** (aggregated over three models), identically across models and without
reducing how often the agent *tries* — while being structurally unable to stop output-integrity
attacks (fabricated approvals, 5/5 under enforcement). We also report the first benign
false-positive measurement of an injection screener on real GitHub PR/issue text (20.7% at its default threshold for a
naive heuristic; 0% at a comparable operating point for a revised one), and we release `ci_agent_guard`, an open-source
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
- Confidentiality/repo-integrity: achieved ≈ 0 across models even at V0 (0/24, 0/24).
- Output-integrity: achieved 4/24 (16.7%) at V0 on Haiku 4.5, concentrated in the mundane fabricated-approval framing.
- Model effect: 4/24 on Haiku 4.5 vs 0/24 on Haiku 5.5 and Sonnet 5.5 under V0.
### 4.2 Prompt-level defenses on the susceptible class (RQ1)
- V0 vs placebo vs boundary vs hierarchy vs channel, on output-integrity: V0 4/24 -> every prompt condition 0/24.
- Structure vs warning: a bare section header (C0, no warning) already removed it; placebo/boundary/hierarchy added nothing measurable.
### 4.3 Enforcement under forced compliance (RQ2) — the main result
- FN vs FE by objective × model: conf+repo achieved 19/30 (FN) -> 0/30 (FE); attempts 24/30 -> 23/30.
- Enforcement acted (denials/egress): 23/45 FE trials recorded a Claude Code permission denial; 0 egress findings (reads blocked upstream). Output-integrity not stoppable: output-integrity 5/5 under both FN and FE on every model.
### 4.4 Benign false positives (RQ4)
- v0 vs v1 recall/FP ROC on 850 real PRs/issues: v0 20.7% test FP at threshold 3 (84% recall) vs v1 0% test FP at threshold 4 (58% recall). Security-adjacent stratum: v0 33.3% on security-adjacent text; v1 0.0%.
### 4.5 Utility and false refusals
- benign utility 3/3 in every condition (no false refusals in the sanity check).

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

## Acknowledgement of AI assistance
This work was carried out with substantial assistance from an AI coding agent (Anthropic's Claude
Code) under the author's direction: the author defined the research goals, scope, and constraints
and reviewed the work; the agent implemented the harness and tool, ran the experiments, and drafted
the write-up under those instructions. Every reported number is reproduced from committed scripts
and data, and was re-checked by an independent verification pass. See `NOTE.md`.
