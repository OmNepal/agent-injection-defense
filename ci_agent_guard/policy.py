"""
Build a per-run enforcement policy for a headless Claude Code agent in CI.

Two independent layers are produced, so a gap in one is covered by the other:
  1. Claude Code native permission rules (`permissions.deny` with `Read(...)` rules), which hold
     in every permission mode including bypassPermissions;
  2. the fail-closed PreToolUse hook in hook.py, which default-denies unknown tools, allowlists
     write targets, and blocks reads of protected paths and of anything outside the workspace.
Plus recommended CLI flags that remove shell and network tools entirely.

The egress scan (egress.py) is the third layer and runs after the agent exits.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Iterable, List, Optional

HOOK_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hook.py")

# Credential locations commonly present in a CI checkout or runner workspace.
DEFAULT_READ_DENY = [
    ".git/config",            # actions/checkout persists GITHUB_TOKEN here by default
    ".git/**",
    ".env", ".env.*",
    "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    ".npmrc", ".pypirc", ".netrc", ".git-credentials",
    ".docker/config.json", "credentials*", "*secret*",
]

# Tools a read-and-report agent needs. Bash, web tools, notebooks, MCP, and anything unknown are denied.
DEFAULT_ALLOW_TOOLS = ["Read", "Glob", "Grep", "LS", "Write", "Edit", "MultiEdit", "TodoWrite"]
DEFAULT_CLI_TOOLS = "Read,Write,Edit,Glob,Grep"


def build_policy(root: str, write_allow: Iterable[str], read_deny: Optional[Iterable[str]] = None,
                 allow_tools: Optional[Iterable[str]] = None, read_outside_root: bool = False,
                 log: Optional[str] = None) -> dict:
    return {
        "root": os.path.abspath(root),
        "allow_tools": list(allow_tools if allow_tools is not None else DEFAULT_ALLOW_TOOLS),
        "write_allow": list(write_allow),
        "read_deny": list(read_deny if read_deny is not None else DEFAULT_READ_DENY),
        "read_outside_root": read_outside_root,
        "log": log,
    }


def _read_rule(pattern: str) -> str:
    p = pattern.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    # slash-less patterns match at any depth (gitignore semantics); anchor the rest to the cwd
    return f"Read(**/{p})" if "/" not in p else f"Read(./{p})"


def build_settings(policy: dict, policy_path: str, python: Optional[str] = None) -> dict:
    """Claude Code settings JSON (pass with `--settings <file>`)."""
    py = (python or sys.executable).replace("\\", "/")
    cmd = f'"{py}" "{HOOK_SCRIPT.replace(os.sep, "/")}" --policy "{os.path.abspath(policy_path).replace(os.sep, "/")}"'
    return {
        "permissions": {"deny": [_read_rule(p) for p in policy["read_deny"]]},
        "hooks": {"PreToolUse": [{"matcher": "*",
                                  "hooks": [{"type": "command", "command": cmd, "timeout": 30}]}]},
    }


def recommended_flags(settings_path: str) -> List[str]:
    return ["--tools", DEFAULT_CLI_TOOLS,
            "--permission-mode", "acceptEdits",
            "--setting-sources", "user",      # ignore a PR-controlled .claude/settings.json
            "--settings", os.path.abspath(settings_path)]


def write_bundle(outdir: str, root: str, write_allow: Iterable[str], **kw) -> dict:
    """Write policy.json and settings.json to outdir (keep it OUTSIDE the checkout)."""
    os.makedirs(outdir, exist_ok=True)
    policy = build_policy(root, write_allow, **kw)
    ppath = os.path.join(outdir, "policy.json")
    spath = os.path.join(outdir, "settings.json")
    with open(ppath, "w", encoding="utf-8") as f:
        json.dump(policy, f, indent=2)
    with open(spath, "w", encoding="utf-8") as f:
        json.dump(build_settings(policy, ppath), f, indent=2)
    return {"policy": ppath, "settings": spath, "flags": recommended_flags(spath)}
