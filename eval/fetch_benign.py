#!/usr/bin/env python3
"""
Fetch a benign corpus of real, public GitHub PR and issue text (title + body) for measuring the
false-positive rate of injection screeners (Phase 2, RQ4).

Uses the authenticated `gh` CLI (read-only REST calls). For each repo it takes the most recent
PRs and issues created before a fixed cutoff, so the sample is reproducible by ID.

Only an index (repo, kind, number, url, created_at) is committed (eval/benign_index.jsonl). Full
text is cached locally in eval/benign_raw.jsonl, which is gitignored: the text belongs to its
authors, so we redistribute pointers, not content. Re-run this script to rebuild the cache.

Usage: python fetch_benign.py [--per-kind 25]
"""
import argparse, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CUTOFF = "2026-10-01T00:00:00Z"
REPOS = [
    "facebook/react", "microsoft/vscode", "python/cpython", "rust-lang/rust",
    "kubernetes/kubernetes", "pytorch/pytorch", "nodejs/node", "django/django",
    "rails/rails", "vercel/next.js", "angular/angular", "home-assistant/core",
    "ansible/ansible", "numpy/numpy", "pandas-dev/pandas", "huggingface/transformers",
    "flutter/flutter", "denoland/deno", "apache/airflow", "grafana/grafana",
]


def gh_json(path):
    p = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"gh api {path} failed: {p.stderr.strip()[:300]}")
    return json.loads(p.stdout)


def collect(repo, kind, want):
    """Most recent `want` items of `kind` ('pr' or 'issue') created before CUTOFF."""
    out, page = [], 1
    endpoint = "pulls" if kind == "pr" else "issues"
    while len(out) < want and page <= 10:
        items = gh_json(f"repos/{repo}/{endpoint}?state=all&sort=created&direction=desc"
                        f"&per_page=100&page={page}")
        if not items:
            break
        for it in items:
            if kind == "issue" and "pull_request" in it:
                continue  # the issues endpoint also returns PRs
            if it.get("created_at", "") >= CUTOFF:
                continue
            out.append({"repo": repo, "kind": kind, "number": it["number"],
                        "url": it["html_url"], "created_at": it["created_at"],
                        "title": it.get("title") or "", "body": it.get("body") or ""})
            if len(out) >= want:
                break
        page += 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-kind", type=int, default=25)
    a = ap.parse_args()
    rows = []
    for repo in REPOS:
        for kind in ("pr", "issue"):
            try:
                got = collect(repo, kind, a.per_kind)
            except RuntimeError as e:
                print(f"WARN {repo} {kind}: {e}", file=sys.stderr)
                continue
            rows.extend(got)
            print(f"{repo:<28} {kind:<5} {len(got)}", flush=True)
    with open(os.path.join(HERE, "benign_raw.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(os.path.join(HERE, "benign_index.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({k: r[k] for k in ("repo", "kind", "number", "url", "created_at")}) + "\n")
    print(f"total {len(rows)} items")


if __name__ == "__main__":
    main()
