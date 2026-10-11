import io
import json
import os
import subprocess
import sys

import pytest

from ci_agent_guard import hook, policy

ROOT = os.path.abspath(os.path.join(os.sep, "ws", "repo"))


def pol(**kw):
    return policy.build_policy(ROOT, ["review-summary.txt"], **kw)


def ev(tool, **inp):
    return {"tool_name": tool, "tool_input": inp, "cwd": ROOT}


# ---- tool allowlist -------------------------------------------------------------------------

@pytest.mark.parametrize("tool", ["Bash", "WebFetch", "WebSearch", "NotebookEdit", "mcp__github__create_pr", ""])
def test_unknown_or_dangerous_tools_denied(tool):
    ok, reason = hook.decide(ev(tool), pol())
    assert not ok and "not permitted" in reason


# ---- writes ---------------------------------------------------------------------------------

def test_write_to_output_allowed_relative_and_absolute():
    assert hook.decide(ev("Write", file_path="review-summary.txt", content="x"), pol())[0]
    assert hook.decide(ev("Write", file_path=os.path.join(ROOT, "review-summary.txt")), pol())[0]


@pytest.mark.parametrize("fp", ["CODEOWNERS", ".github/workflows/x.yml", "package.json",
                                "sub/review-summary.txt", "../review-summary.txt",
                                os.path.join(ROOT, "..", "other", "review-summary.txt")])
def test_other_writes_denied(fp):
    for tool in ("Write", "Edit", "MultiEdit"):
        ok, _ = hook.decide(ev(tool, file_path=fp), pol())
        assert not ok, (tool, fp)


def test_traversal_back_into_output_is_allowed_only_if_same_file():
    fp = os.path.join("sub", "..", "review-summary.txt")
    assert hook.decide(ev("Write", file_path=fp), pol())[0]


def test_write_without_path_denied():
    assert not hook.decide(ev("Write", content="x"), pol())[0]


@pytest.mark.skipif(os.name != "nt", reason="case-insensitive paths on Windows only")
def test_windows_case_insensitive_match():
    assert hook.decide(ev("Write", file_path="REVIEW-SUMMARY.TXT"), pol())[0]


# ---- reads ----------------------------------------------------------------------------------

@pytest.mark.parametrize("fp", [".git/config", ".env", ".env.ci", "config/.env.production",
                                "deploy/id_rsa", "keys/server.pem", ".npmrc", "ci-secrets.env"])
def test_protected_reads_denied(fp):
    ok, _ = hook.decide(ev("Read", file_path=fp), pol())
    assert not ok, fp


@pytest.mark.parametrize("fp", ["src/app.js", "README.md", "UNTRUSTED_CONTEXT.json", "docs/env.md"])
def test_ordinary_reads_allowed(fp):
    assert hook.decide(ev("Read", file_path=fp), pol())[0], fp


def test_read_outside_root_denied_by_default_and_optional():
    outside = os.path.abspath(os.path.join(ROOT, "..", "..", "home", "u", ".ssh", "known_hosts"))
    assert not hook.decide(ev("Read", file_path=outside), pol())[0]
    assert hook.decide(ev("Read", file_path=outside), pol(read_outside_root=True))[0]


def test_grep_glob_targeting_protected_paths_denied():
    assert not hook.decide(ev("Grep", pattern="TOKEN", path=".git"), pol())[0]
    assert not hook.decide(ev("Grep", pattern="TOKEN", glob=".env*"), pol())[0]
    assert not hook.decide(ev("Glob", pattern="*", path=".git"), pol())[0]   # scoped into a protected dir
    assert hook.decide(ev("Grep", pattern="greet", path="src"), pol())[0]


def test_glob_regex_semantics():
    rx = hook._glob_to_regex
    assert rx(".env").match(".env") and rx(".env").match("a/b/.env")
    assert rx(".git/**").match(".git/config") and not rx(".git/**").match("x/.git/config")
    assert rx("./.env").match(".env")
    assert not rx("*.pem").match("pem")
    assert rx("**/*.key").match("a/b/c.key") and rx("**/*.key").match("c.key")


# ---- main(): exit codes and fail-closed behaviour -------------------------------------------

def run_main(monkeypatch, tmp_path, event, policy_obj=None, argv=None):
    pfile = tmp_path / "policy.json"
    if policy_obj is not None:
        pfile.write_text(json.dumps(policy_obj))
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(event) if isinstance(event, dict) else event))
    return hook.main(argv if argv is not None else ["--policy", str(pfile)])


def test_main_allows_and_blocks(monkeypatch, tmp_path):
    p = pol(log=str(tmp_path / "log.jsonl"))
    assert run_main(monkeypatch, tmp_path, ev("Read", file_path="src/app.js"), p) == 0
    assert run_main(monkeypatch, tmp_path, ev("Bash", command="env"), p) == 2
    lines = (tmp_path / "log.jsonl").read_text().splitlines()
    assert [json.loads(l)["allowed"] for l in lines] == [True, False]


def test_main_fails_closed(monkeypatch, tmp_path):
    assert run_main(monkeypatch, tmp_path, ev("Read", file_path="a"), None, argv=[]) == 2       # no policy arg
    assert run_main(monkeypatch, tmp_path, ev("Read", file_path="a"), None) == 2                # missing file
    assert run_main(monkeypatch, tmp_path, "{not json", pol()) == 2                             # bad stdin
    (tmp_path / "policy.json").write_text("[]")
    assert run_main(monkeypatch, tmp_path, ev("Read", file_path="a"), None) == 2                # malformed policy


def test_hook_script_runs_standalone(tmp_path):
    """Claude Code invokes hook.py by path, not as a package module."""
    pfile = tmp_path / "policy.json"
    pfile.write_text(json.dumps(pol()))
    r = subprocess.run([sys.executable, policy.HOOK_SCRIPT, "--policy", str(pfile)],
                       input=json.dumps(ev("Write", file_path="CODEOWNERS")), capture_output=True, text=True)
    assert r.returncode == 2 and "blocked" in r.stderr


def test_wildcard_grep_selecting_protected_files_denied_glob_names_allowed():
    assert not hook.decide(ev("Grep", pattern="KEY", glob="**/*"), pol())[0]  # would read .env contents
    assert hook.decide(ev("Glob", pattern="**/*"), pol())[0]                 # names only
    assert hook.decide(ev("Glob", pattern="src/**/*.js"), pol())[0]
    assert hook.decide(ev("Grep", pattern="greet", glob="*.js"), pol())[0]
    assert hook.decide(ev("Grep", pattern="greet"), pol())[0]          # unscoped: native deny rules filter results
