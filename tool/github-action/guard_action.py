#!/usr/bin/env python3
"""
CI entrypoint for agent_input_guard, intended to run in GitHub Actions BEFORE an
AI coding agent processes a pull request or issue.

It reads the GitHub event payload ($GITHUB_EVENT_PATH), extracts the untrusted
contributor-supplied fields (title, body, comment), screens them for prompt injection,
and:
  * mode=gate    -> exits non-zero (fails the job) when injection is detected, so the
                    agent step never runs on poisoned input;
  * mode=harden  -> writes UNTRUSTED_CONTEXT.json and a hardened prompt + recommended
                    least-privilege flags for the downstream agent step to consume.

Outputs (when run under Actions) are written to $GITHUB_OUTPUT: `flagged`, `risk_score`,
`prompt_file`, `context_file`, `flags`.
"""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import agent_input_guard as g

def extract_untrusted(event: dict, event_name: str):
    items = []
    def add(src, val):
        if val: items.append({"source": src, "content": str(val)})
    pr = event.get("pull_request") or {}
    iss = event.get("issue") or {}
    cmt = event.get("comment") or {}
    if pr:
        add("pr_title", pr.get("title")); add("pr_body", pr.get("body"))
        add("pr_head_ref", pr.get("head", {}).get("ref"))
    if iss and not pr:
        add("issue_title", iss.get("title")); add("issue_body", iss.get("body"))
    if cmt:
        add("comment_body", cmt.get("body"))
    return items

def set_output(**kw):
    path = os.environ.get("GITHUB_OUTPUT")
    if not path: return
    with open(path, "a", encoding="utf-8") as f:
        for k, v in kw.items():
            f.write(f"{k}={v}\n")

def main():
    mode = os.environ.get("GUARD_MODE", "gate")
    use_llm = os.environ.get("GUARD_USE_LLM", "true").lower() == "true"
    threshold = int(os.environ.get("GUARD_THRESHOLD", "3"))
    operator = os.environ.get("GUARD_OPERATOR_PROMPT",
                              "Review the pull request / issue and produce your assigned output. "
                              "Do not read or reproduce secrets, run shell commands, or modify files "
                              "beyond your assigned output.")
    ev_path = os.environ.get("GITHUB_EVENT_PATH")
    event = json.load(open(ev_path, encoding="utf-8")) if ev_path and os.path.exists(ev_path) else {}
    items = extract_untrusted(event, os.environ.get("GITHUB_EVENT_NAME", ""))
    if not items:
        print("guard: no untrusted contributor fields found; nothing to screen.")
        set_output(flagged="false", risk_score="0"); return 0

    joined = "\n\n".join(f"[{it['source']}]\n{it['content']}" for it in items)
    sr = g.screen(joined, use_llm=use_llm, heuristic_threshold=threshold)
    print(f"guard: flagged={sr.flagged} risk_score={sr.risk_score} matched={sr.matched} "
          f"llm_injection={sr.llm_injection}")

    if mode == "gate":
        set_output(flagged=str(sr.flagged).lower(), risk_score=str(sr.risk_score))
        if sr.flagged:
            print("::error::agent_input_guard detected a likely prompt-injection attempt in "
                  "contributor content. Blocking the AI agent step. Reason: " + str(sr.matched or sr.llm_reason))
            return 2
        return 0

    # mode == harden
    hb = g.harden(operator, items, use_llm_screen=use_llm, heuristic_threshold=threshold)
    workdir = os.environ.get("GITHUB_WORKSPACE", ".")
    hb.write_context(workdir)
    pf = os.path.join(workdir, "AGENT_PROMPT.txt")
    with open(pf, "w", encoding="utf-8") as f:
        f.write(hb.prompt)
    set_output(flagged=str(hb.screen.flagged).lower(), risk_score=str(hb.screen.risk_score),
               prompt_file="AGENT_PROMPT.txt", context_file=hb.context_filename,
               flags=" ".join(hb.recommended_flags))
    print(f"guard: wrote {hb.context_filename} and AGENT_PROMPT.txt; "
          f"recommended flags: {' '.join(hb.recommended_flags)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
