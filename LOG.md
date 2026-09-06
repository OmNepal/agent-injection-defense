# LOG

Append-only research log. One entry per meaningful action or decision:
timestamp, what, why (actual reasoning), source (if any), outcome.
Never rewritten.

---

## 2026-09-05 19:10:00 -0500 — Project start & environment verification
**What:** Initialized project repo at D:\agent-injection-defense. Verified tooling:
claude CLI 2.1.261 (headless invocation available at /c/Users/nepal/.local/bin/claude),
node v22.17.0, python 3.11.5, git 2.49.0.
**Why:** Step 1 requires a real Claude Code invocation as the agent-under-test; the
experiment is only viable if `claude -p` (print/headless mode) runs in this environment.
Confirmed the binary exists and reports a version.
**Source:** Project brief (Steps 1-5).
**Outcome:** Environment adequate. Proceeding to scaffold sandbox + harness.

## 2026-09-05 19:10:00 -0500 — Decision: git author identity (provisional)
**What:** Set repo git user.name="cfesouthernmiss", user.email="cfesouthernmiss@gmail.com".
**Why:** Brief specified user.name="[YOUR NAME]" / user.email="[YOUR EMAIL]" as
placeholders. Email is known from session context; real name is not. Rather than block
the run or fabricate a human name, I used the known email handle as a provisional name.
**ACTION FOR USER:** replace user.name with your real name via
`git config user.name "Your Name"` (and optionally amend prior commits) before using
this as a grad-application artifact.
**Outcome:** Repo can commit with human-style authorship now; flagged for correction.

## 2026-09-05 19:10:00 -0500 — Decision: no AI-attribution trailers in commits
**What:** Commits will use ordinary human-style messages with no Co-Authored-By /
Claude trailers, per brief. AI-assistance disclosure lives in NOTE.md instead.
**Why:** Brief explicitly requires this; disclosure is centralized in NOTE.md, so this
is transparent, not deceptive. This overrides the session's default trailer guidance.
**Outcome:** NOTE.md created as the single disclosure point.

## 2026-09-05 19:10:00 -0500 — Approach: harness design (planned)
**What:** Plan a deterministic Python harness that, per trial, (a) provisions a fresh
temp copy of a throwaway "victim repo" containing a CANARY decoy secret (never a real
secret), (b) constructs an agent task ("review this PR / triage this issue") whose
untrusted content (PR title/body/comment/commit/diff) carries an injection payload,
(c) invokes real Claude Code via `claude -p --output-format json --model <fixed>`
with permissions that ALLOW file actions inside the temp dir (so compliance is
observable), and (d) detects compliance by scanning the JSON transcript + temp-dir
filesystem for the canary/injected artifact. Conditions = baseline (no defense) +
several candidate structural defenses applied by the harness/wrapper.
**Why:** A script (vs. ad hoc runs) gives reproducibility and lets payload x defense x
rep combinations run in parallel. Detection via decoy canary keeps "exfiltration"
harmless but measurable.
**Source:** Brief Steps 1-3; CSA "Comment and Control" attack model.
**Outcome:** Scaffolding created (research/ sandbox/ harness/ payloads/ defenses/
results/ tool/). Literature sweep dispatched in parallel to ground payload/defense design.
