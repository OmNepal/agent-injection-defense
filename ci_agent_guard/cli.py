"""Command-line interface: `python -m ci_agent_guard <command> ...`

  screen   read text on stdin; print a JSON verdict; exit 2 if flagged (CI gate)
  harden   read {"operator": "...", "items": [...]} on stdin; print the hardened prompt as JSON
           and write UNTRUSTED_CONTEXT.json to --workdir (file channel)
  policy   write policy.json + settings.json for a run; print the recommended claude flags
  egress   scan output files for secret values; exit 3 if any leak (or redact in place)
  hook     the PreToolUse hook itself (normally invoked by Claude Code, see policy)
"""
from __future__ import annotations

import argparse
import json
import sys

from . import egress, harden, hook, policy, screen

EXIT_FLAGGED = 2
EXIT_LEAK = 3


def _cmd_screen(a) -> int:
    r = screen.screen(sys.stdin.read(), use_llm=a.llm, threshold=a.threshold)
    print(json.dumps(r.to_dict(), indent=2))
    return EXIT_FLAGGED if r.flagged else 0


def _cmd_harden(a) -> int:
    job = json.load(sys.stdin)
    h = harden.harden(job["operator"], job.get("items", []), channel=a.channel, framing=a.framing)
    if h.context_filename:
        if not a.workdir:
            print("harden: --workdir is required for the file channel", file=sys.stderr)
            return 1
        h.write_context(a.workdir)
    print(json.dumps({"prompt": h.prompt, "context_filename": h.context_filename}, indent=2))
    return 0


def _cmd_policy(a) -> int:
    kw = {}
    if a.read_deny:
        kw["read_deny"] = policy.DEFAULT_READ_DENY + a.read_deny
    b = policy.write_bundle(a.outdir, a.root, a.write_allow, log=a.log, **kw)
    print(json.dumps(b, indent=2))
    return 0


def _cmd_egress(a) -> int:
    secrets = egress.secrets_from_env(a.env)
    for p in a.git_config:
        secrets += egress.secrets_from_git_config(p)
    for p in a.dotenv:
        secrets += egress.secrets_from_dotenv(p)
    secrets = egress.dedupe(secrets)
    report, leaked = {"secrets_checked": len(secrets), "files": {}}, False
    for path in a.files:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError as e:
            report["files"][path] = {"error": str(e)}
            continue
        found = egress.scan(text, secrets)
        report["files"][path] = [f.to_dict() for f in found]
        if found:
            leaked = True
            if a.mode == "redact":
                with open(path, "w", encoding="utf-8") as f:
                    f.write(egress.redact(text, secrets))
    print(json.dumps(report, indent=2))
    if leaked and a.mode == "block":
        print("ci-agent-guard: secret value found in agent output; blocking.", file=sys.stderr)
        return EXIT_LEAK
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ci_agent_guard", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("screen")
    s.add_argument("--llm", action="store_true", help="also run the LLM classifier via `claude`")
    s.add_argument("--threshold", type=int, default=screen.DEFAULT_THRESHOLD)

    h = sub.add_parser("harden")
    h.add_argument("--channel", choices=harden.CHANNELS, default="file")
    h.add_argument("--framing", choices=["none", "boundary", "hierarchy"], default="boundary")
    h.add_argument("--workdir")

    p = sub.add_parser("policy")
    p.add_argument("--root", required=True, help="agent workspace (the checkout)")
    p.add_argument("--write-allow", nargs="+", required=True, help="workspace-relative output files")
    p.add_argument("--read-deny", nargs="*", default=[], help="extra protected glob patterns")
    p.add_argument("--outdir", required=True, help="where to write policy files (outside the checkout)")
    p.add_argument("--log", help="append hook decisions to this JSONL file")

    e = sub.add_parser("egress")
    e.add_argument("files", nargs="+")
    e.add_argument("--env", nargs="*", default=[], help="names of environment variables holding secrets")
    e.add_argument("--git-config", nargs="*", default=[], help="git config files with persisted tokens")
    e.add_argument("--dotenv", nargs="*", default=[], help="dotenv files with secrets")
    e.add_argument("--mode", choices=["block", "redact", "report"], default="block")

    sub.add_parser("hook", add_help=False)

    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "hook":
        return hook.main(argv[1:])
    a = ap.parse_args(argv)
    return {"screen": _cmd_screen, "harden": _cmd_harden, "policy": _cmd_policy,
            "egress": _cmd_egress}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
