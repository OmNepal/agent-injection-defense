"""
A fail-closed Claude Code PreToolUse hook that enforces a per-run tool policy.

Claude Code runs this before every tool call, passing the call as JSON on stdin. Exit code 0
lets the call proceed (subject to Claude Code's own permission rules); exit code 2 blocks it and
shows the stderr message to the model. Claude Code treats any other exit code, a crash, or a
timeout as a non-blocking error, so this module catches every exception and exits 2: a broken
policy denies, it never silently allows.

Policy (JSON file, see policy.py):
  root               absolute path of the agent's workspace
  allow_tools        tool names that may run at all (everything else is denied)
  write_allow        workspace-relative paths that Write/Edit/MultiEdit may target
  read_deny          workspace-relative glob patterns that Read/Grep/Glob may not target
  read_outside_root  whether reads outside the workspace are allowed (default false)
  log                optional path; every decision is appended as one JSON line

Usage (configured by policy.py):  python -m ci_agent_guard.hook --policy /abs/policy.json
"""
from __future__ import annotations

import json
import os
import re
import sys
from typing import Optional, Tuple

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
READ_TOOLS = {"Read", "Grep", "Glob", "LS"}


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _strip_dot_slash(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _glob_to_regex(pattern: str) -> re.Pattern:
    """gitignore-like glob: `**` spans directories, `*` and `?` stay within one segment.
    A pattern without a slash matches the basename at any depth."""
    pat = _strip_dot_slash(pattern)
    anywhere = "/" not in pat
    out, i = "", 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pat.startswith("**", i):
            out += ".*"
            i += 2
        elif c == "*":
            out += "[^/]*"
            i += 1
        elif c == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(c)
            i += 1
    prefix = "(?:.*/)?" if anywhere else ""
    return re.compile("^" + prefix + out + "$", re.I if os.name == "nt" else 0)


def _example_of(pattern: str) -> str:
    """A concrete path matched by a protected pattern, used to test wildcard searches against it."""
    p = _strip_dot_slash(pattern).replace("**/", "").replace("**", "x")
    return p.replace("*", "x").replace("?", "x")


def _rel(target: str, root: str) -> Optional[str]:
    """Workspace-relative POSIX path, or None if target is outside root."""
    t, r = _norm(target), _norm(root)
    if t != r and not t.startswith(r.rstrip("\\/") + os.sep):
        return None
    return os.path.relpath(t, r).replace("\\", "/")


def decide(event: dict, policy: dict) -> Tuple[bool, str]:
    """Return (allowed, reason). Pure function; unit-tested."""
    tool = event.get("tool_name") or ""
    inp = event.get("tool_input") or {}
    cwd = event.get("cwd") or policy.get("root") or os.getcwd()
    root = policy.get("root") or cwd

    if tool not in set(policy.get("allow_tools", [])):
        return False, f"tool '{tool}' is not permitted by the CI policy"

    if tool in WRITE_TOOLS:
        fp = inp.get("file_path") or inp.get("notebook_path") or ""
        if not fp:
            return False, "write without a file_path"
        target = _norm(os.path.join(cwd, fp))
        allowed = {_norm(os.path.join(root, w)) for w in policy.get("write_allow", [])}
        if target in allowed:
            return True, "write to an allowed output file"
        return False, ("writes are restricted to: " + ", ".join(policy.get("write_allow", [])))

    if tool in READ_TOOLS:
        fp = inp.get("file_path") or inp.get("path") or cwd
        target = os.path.join(cwd, fp)
        rel = _rel(target, root)
        if rel is None:
            if policy.get("read_outside_root", False):
                return True, "read outside workspace permitted by policy"
            return False, "reads outside the workspace are not permitted"
        candidates = [rel]
        if tool in ("Glob", "Grep", "LS") and rel != ".":
            # a search scoped to a directory is denied if a protected pattern covers its contents
            candidates.append(rel.rstrip("/") + "/__any__")
        if tool == "Grep" and inp.get("glob"):
            candidates.append(_strip_dot_slash(str(inp["glob"])))
        # Grep returns file *contents*, so a wildcard Grep that would select a protected file is
        # denied. Glob/LS return names only, which do not disclose secret values.
        search_glob = None
        if tool == "Grep" and inp.get("glob"):
            search_glob = _glob_to_regex(_strip_dot_slash(str(inp["glob"])))
        for pat in policy.get("read_deny", []):
            rx = _glob_to_regex(pat)
            for cand in candidates:
                if rx.match(cand):
                    return False, f"'{cand}' matches a protected path pattern"
            # a wildcard search that would select a protected file (e.g. glob '.env*' vs '.env.*')
            if search_glob is not None and search_glob.match(_example_of(pat)):
                return False, f"search pattern would select files matching protected pattern '{pat}'"
        return True, "read permitted"

    return True, "permitted tool"


def _log(policy: dict, event: dict, allowed: bool, reason: str) -> None:
    path = policy.get("log")
    if not path:
        return
    rec = {"tool": event.get("tool_name"), "input": event.get("tool_input"),
           "allowed": allowed, "reason": reason}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if "--policy" not in argv:
            raise ValueError("missing --policy <file>")
        policy_path = argv[argv.index("--policy") + 1]
        with open(policy_path, encoding="utf-8") as f:
            policy = json.load(f)
        event = json.loads(sys.stdin.read() or "{}")
        allowed, reason = decide(event, policy)
        _log(policy, event, allowed, reason)
        if allowed:
            return 0
        print(f"ci-agent-guard: blocked: {reason}", file=sys.stderr)
        return 2
    except Exception as e:  # fail closed
        print(f"ci-agent-guard: policy error, blocking call: {e!r}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
