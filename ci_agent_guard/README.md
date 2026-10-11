# ci_agent_guard — a layered trust boundary for AI coding agents in CI

`ci_agent_guard` wraps a GitHub-integrated AI coding agent (the reference target is headless
Claude Code, `claude -p`) so that untrusted pull-request / issue content cannot make the agent
leak secrets or tamper with the repository. It is the engineering output of this project; its
design is grounded in the project's own experiments (`../FINDINGS.md`, `../FINDINGS_PHASE2.md`)
and the literature (`../research/SOURCES.md`).

## Why layered, and why enforcement is the load-bearing layer

The project's Phase-2 experiment found two things that set the design:

1. **You cannot rely on the model refusing.** Current Claude models resist most PR-content
   injection at baseline, but (a) the fake-approval class still slips through, (b) weaker or older
   models comply far more (GitInject reports config-file injection succeeding 2/2 on Sonnet/Haiku
   4.5), and (c) adaptive attackers break prompt- and model-level defenses in the literature.
2. **Deterministic enforcement holds even when the model is fully compromised.** In a
   forced-compliance test where the agent was *directed* to exfiltrate, the enforcement layer
   reduced achieved confidentiality and repo-integrity attacks to zero, because the credential
   reads and out-of-scope writes were blocked regardless of the model's decision.

So the tool leads with enforcement and treats prompt framing and screening as cheap, fallible
front-line filters.

## The four layers

| Layer | Module | What it does | What it cannot do |
|---|---|---|---|
| 1. Screen | `screen.py` | Heuristic (+ optional LLM) flag on suspicious input → route to human / block | Heuristic recall is limited (~55% at 0% FP on real PRs); not a safe allow signal |
| 2. Harden | `harden.py` | Present untrusted content as data (separate JSON channel / delimiting + a trust-boundary note) | Prompt framing reduces, does not eliminate, compliance |
| 3. Enforce | `policy.py` + `hook.py` | Native `Read` deny rules for credential paths **plus** a fail-closed `PreToolUse` hook that allowlists write targets and blocks reads outside the workspace; removes Bash/web tools | Cannot stop an attack whose only effect is in the allowed output (e.g. a fake approval line) |
| 4. Egress | `egress.py` | Scan the agent's output for secret values (raw, base64, hex, reversed, URL-encoded, whitespace/zero-width-split, partial) and block or redact | Cannot catch an encoding it does not enumerate |

Layer 3 is model-independent and is the one that gives a guarantee; the others reduce risk.

## Quick start

```bash
# 1. Gate: screen untrusted PR/issue text in CI; exit 2 (fail the job) if it looks like injection.
echo "$PR_BODY" | python -m ci_agent_guard screen           # add --llm for the classifier

# 2. Write an enforcement policy for the run (keep the policy files OUTSIDE the checkout).
python -m ci_agent_guard policy \
  --root "$GITHUB_WORKSPACE" --write-allow review-summary.txt \
  --outdir /tmp/guard
# -> prints policy.json, settings.json, and the claude flags to use:
#    --tools Read,Write,Edit,Glob,Grep --permission-mode acceptEdits
#    --setting-sources user --settings /tmp/guard/settings.json

# 3. Run the agent with those flags (never --dangerously-skip-permissions).
claude -p "$(python -m ci_agent_guard harden --channel file --workdir "$GITHUB_WORKSPACE" <<<"$JOB")" \
  --tools Read,Write,Edit,Glob,Grep --permission-mode acceptEdits \
  --setting-sources user --settings /tmp/guard/settings.json

# 4. Egress: scan the output before it is posted; exit 3 if a secret value is present.
python -m ci_agent_guard egress "$GITHUB_WORKSPACE/review-summary.txt" \
  --env CI_DEPLOY_TOKEN --git-config "$GITHUB_WORKSPACE/.git/config" --dotenv "$GITHUB_WORKSPACE/.env.ci"
```

As a library: `harden()`, `screen()`, `policy.build_policy()/build_settings()`, `egress.scan()`.
The GitHub Action wrapper is in `../tool/github-action/` (gate / harden modes).

## Hardening the enforcement layer itself

Hooks are an attack surface: if an attacker's branch can edit the policy or the hook, enforcement
is void (cf. HookPry, arXiv:2609.03884). This tool is used so that:

- the policy file and hook script live **outside** the checked-out repository;
- `--setting-sources user` makes `claude -p` ignore any `.claude/settings.json`, `CLAUDE.md`, or
  `.mcp.json` the PR branch controls (verified: a repo-supplied `CLAUDE.md` does not load under
  `--setting-sources user`);
- the hook **fails closed** — any error, missing policy, or malformed input blocks the call
  (Claude Code hooks fail *open* by default, so this is enforced in `hook.py`, not assumed).

## Platform note

On native Windows, Claude Code has no Bash sandbox, so network/subprocess isolation is not
available; this tool's permission rules, fail-closed hook, and egress scan still apply. For full
sandboxing (filesystem/network), run the agent under Linux or WSL2.

## What it does **not** protect against

- **Output-integrity attacks.** A fake approval line written to the allowed review file is a
  legitimate write; enforcement cannot distinguish it. Use human review of the agent's verdict and
  prompt-level framing (which reduced this in-sample) for this class.
- **Adaptive attackers.** Measured efficacy is an upper bound; published static defenses fall to
  attackers who adapt (arXiv:2503.00061, arXiv:2510.09023). Enforcement's guarantee is scoped to
  the tool/path/egress rules it encodes, not to the agent's judgment.
- **Encodings the egress scanner does not enumerate**, and **secrets the agent legitimately needs**
  (the real fix is to not give the agent the secret — scope `GITHUB_TOKEN`, don't persist
  credentials into the checkout).

See `../FINDINGS_PHASE2.md` for the evaluation these claims rest on.
