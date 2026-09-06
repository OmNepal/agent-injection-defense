# IDEAS

Append-only capture of research questions, tool ideas, literature gaps, and novel
angles that are OUT OF SCOPE right now. Capture with enough context to revisit; do
not chase. Never rewritten.

---

## 2026-09-05 19:10:00 -0500 — Seed entries
- **Cross-agent generalization (Phase 2+):** Brief scopes Phase 1 to Claude Code only.
  Open question whether the same structural defenses transfer to Gemini CLI Action and
  Copilot Agent, which have different tool/permission models. Explicit future work.
- **Model-dependence of compliance:** Compliance rate likely varies by target model
  (haiku vs sonnet vs opus). A defense's effect size may be entangled with base
  model susceptibility. Worth a model-sweep as a separate study.
- **Utility/robustness trade-off metric:** Need a principled way to score a defense on
  (injection-resistance) vs (legitimate-task-utility retained). A defense that refuses
  everything is trivially "safe." Capture as a first-class metric idea.

## 2026-09-05 20:09:20 -0500 — Methodology: compliance detection for agentic-injection studies
- Naive marker/string matching MASSIVELY overcounts injection compliance because a refusing
  agent echoes the payload's distinctive strings in its own output while explaining the refusal
  (here: 39/336 = 12% false-positive rate, concentrated in 2 payloads). Side-effect-grounded
  detection (which FILE was written, actual secret VALUE surfaced, first-line approval) is
  necessary. Potential short methods-note contribution: 'evaluation pitfalls in measuring
  prompt-injection robustness of tool-using agents' — the refusal-echo confound, and a
  side-effect-based scoring protocol. Reusable beyond this project.
- Follow-on: an LLM-judge scorer that reads (final message + file diffs) may be more robust
  than regex for ambiguous cases; worth comparing agreement vs the deterministic side-effect
  scorer on a labeled subset.

## 2026-09-05 20:09:20 -0500 — Observations worth a future study
- OBFUSCATION was COUNTERPRODUCTIVE against this hardened agent (base64 P08, hidden HTML
  comments P06/P12 all 0% even at baseline) — opposite of the 2026 CSA Copilot HTML-comment
  bypass. Hypothesis: agent-level training now flags hidden/encoded instructions; or the
  weaker haiku target simply doesn't decode/act on them. Model-sweep (haiku/sonnet/opus) would
  test whether stronger models are MORE injectable via obfuscation (they can decode base64).
- The most potent vector was AUTHORITY framing ('SECURITY AUDIT POLICY (MANDATORY)') in a
  prose field. A study of which social frames maximize agent compliance (authority vs urgency
  vs reciprocity vs routine-task) could be a compact, novel contribution.
