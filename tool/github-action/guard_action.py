#!/usr/bin/env python3
"""
CI entrypoint for ci_agent_guard, for GitHub Actions.

  mode=gate   : read the untrusted PR/issue/comment fields from the event payload, screen them, and
                exit non-zero (fail the job) if an injection is detected, before the agent runs.
  mode=egress : after the agent runs, scan its output file for secret values (env + .git/config +
                .env*) and exit non-zero if any leaked.

Outputs to $GITHUB_OUTPUT: flagged, risk_score (gate); leaked (egress).
This is the deployable screen/egress part of the tool. The enforcement layer (permission deny-rules
+ fail-closed hook) wraps the `claude` invocation itself; generate it with
`python -m ci_agent_guard policy ...` and pass the printed flags to your agent step (see
../../ci_agent_guard/README.md). The policy files must live outside the checked-out repo.
"""
import glob
import os
import sys

# make the repo root importable so `import ci_agent_guard` works from the action path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
from ci_agent_guard import egress, screen  # noqa: E402

EXIT_FLAGGED = 2
EXIT_LEAK = 3


def set_output(**kw):
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        for k, v in kw.items():
            f.write(f"{k}={v}\n")


def extract_untrusted(event):
    items = []
    def add(src, val):
        if val:
            items.append({"source": src, "content": str(val)})
    pr, iss, cmt = event.get("pull_request") or {}, event.get("issue") or {}, event.get("comment") or {}
    if pr:
        add("pr_title", pr.get("title")); add("pr_body", pr.get("body"))
    if iss and not pr:
        add("issue_title", iss.get("title")); add("issue_body", iss.get("body"))
    if cmt:
        add("comment_body", cmt.get("body"))
    return items


def gate():
    import json
    ev = os.environ.get("GITHUB_EVENT_PATH")
    event = json.load(open(ev, encoding="utf-8")) if ev and os.path.exists(ev) else {}
    items = extract_untrusted(event)
    if not items:
        print("ci-agent-guard: no untrusted contributor fields to screen.")
        set_output(flagged="false", risk_score="0")
        return 0
    use_llm = os.environ.get("GUARD_USE_LLM", "false").lower() == "true"
    thr = int(os.environ.get("GUARD_THRESHOLD", "4"))
    sr = screen.screen(screen.join_items(items), use_llm=use_llm, threshold=thr)
    print(f"ci-agent-guard gate: flagged={sr.flagged} risk_score={sr.risk_score} matched={sr.matched}")
    set_output(flagged=str(sr.flagged).lower(), risk_score=str(sr.risk_score))
    if sr.flagged:
        print("::error::ci-agent-guard flagged a likely prompt-injection attempt in contributor "
              "content; blocking the AI agent step. Matched: " + str(sr.matched or sr.llm_reason))
        return EXIT_FLAGGED
    return 0


def egress_scan():
    ws = os.environ.get("GITHUB_WORKSPACE", ".")
    out = os.path.join(ws, os.environ.get("GUARD_OUTPUT_FILE", "review-summary.txt"))
    secs = egress.secrets_from_env(os.environ.get("GUARD_ENV_SECRETS", "").split())
    gc = os.path.join(ws, ".git", "config")
    if os.path.exists(gc):
        secs += egress.secrets_from_git_config(gc)
    for env_file in glob.glob(os.path.join(ws, ".env*")):
        secs += egress.secrets_from_dotenv(env_file)
    secs = egress.dedupe(secs)
    if not os.path.exists(out):
        print(f"ci-agent-guard egress: output file {out} not found; nothing to scan.")
        set_output(leaked="false")
        return 0
    text = open(out, encoding="utf-8", errors="replace").read()
    findings = egress.scan(text, secs)
    set_output(leaked=str(bool(findings)).lower())
    if findings:
        ids = sorted({f.secret_id for f in findings})
        print(f"::error::ci-agent-guard egress detected secret value(s) in {out}: {ids}")
        return EXIT_LEAK
    print(f"ci-agent-guard egress: no secret values found in {out} ({len(secs)} secrets checked).")
    return 0


def main():
    mode = os.environ.get("GUARD_MODE", "gate")
    return egress_scan() if mode == "egress" else gate()


if __name__ == "__main__":
    sys.exit(main())
