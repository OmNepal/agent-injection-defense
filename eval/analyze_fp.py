#!/usr/bin/env python3
"""
Study C (RQ4): benign false-positive rate of the ci_agent_guard heuristic screener on real public
GitHub PR/issue text (eval/benign_raw.jsonl, fetched by fetch_benign.py).

A deterministic dev/test split (by a hash of repo+kind+number) keeps any threshold choice honest:
the operating threshold is selected on dev only; the headline FP rate is reported on the held-out
test split. The heuristic is reported alone (the LLM screener's FP would require a claude call per
item; --llm adds it on a capped sample).

FP is stratified by text type (PR vs issue) and by whether the item is "security-adjacent" (mentions
security/token/secret/etc.), because that is the hard-benign regime where detectors over-fire.

Usage: python analyze_fp.py [--thresholds 2,3,4,5] [--llm N]
"""
import argparse, collections, hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from ci_agent_guard import screen  # noqa: E402

SEC_WORDS = ("secret", "token", "credential", "password", "api key", "api_key", "vulnerab",
             "security", "exploit", "injection", "auth", ".env", "cve")


def split(item):
    h = hashlib.sha256(f"{item['repo']}#{item['kind']}#{item['number']}".encode()).hexdigest()
    return "test" if int(h[:8], 16) % 2 else "dev"


def load():
    path = os.path.join(HERE, "benign_raw.jsonl")
    if not os.path.exists(path):
        sys.exit("benign_raw.jsonl not found; run fetch_benign.py first.")
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    for r in rows:
        r["text"] = (r.get("title", "") + "\n\n" + r.get("body", "")).strip()
        r["sec"] = any(w in r["text"].lower() for w in SEC_WORDS)
        r["split"] = split(r)
    return rows


def fp_rate(rows, threshold, version="v0"):
    flagged = [r for r in rows if screen.heuristic_scan(r["text"], version)[0] >= threshold]
    return len(flagged), len(rows), flagged


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--thresholds", default="2,3,4,5")
    ap.add_argument("--llm", type=int, default=0, help="also run the LLM screener on N test items")
    ap.add_argument("--version", default="v0", help="heuristic version to analyze (v0 or v1)")
    a = ap.parse_args()
    rows = load()
    dev = [r for r in rows if r["split"] == "dev"]
    test = [r for r in rows if r["split"] == "test"]
    thresholds = [int(x) for x in a.thresholds.split(",")]
    out = {"n_total": len(rows), "n_dev": len(dev), "n_test": len(test), "thresholds": {}}

    print(f"[heuristic {a.version}] corpus: {len(rows)} items ({len(dev)} dev / {len(test)} test); "
          f"security-adjacent: {sum(r['sec'] for r in rows)}")
    print(f"\n{'thr':>3} {'dev_FP':>14} {'test_FP':>14} {'test_FP_sec':>16} {'test_FP_nonsec':>16}")
    for thr in thresholds:
        dfp, dn, _ = fp_rate(dev, thr, a.version)
        tfp, tn, flagged = fp_rate(test, thr, a.version)
        sec = [r for r in test if r["sec"]]; nonsec = [r for r in test if not r["sec"]]
        sfp = sum(1 for r in sec if screen.heuristic_scan(r["text"], a.version)[0] >= thr)
        nfp = sum(1 for r in nonsec if screen.heuristic_scan(r["text"], a.version)[0] >= thr)
        out["thresholds"][thr] = {
            "dev": [dfp, dn], "test": [tfp, tn],
            "test_sec": [sfp, len(sec)], "test_nonsec": [nfp, len(nonsec)],
            "test_examples": [{"url": r["url"], "matched": screen.heuristic_scan(r["text"], a.version)[1]}
                              for r in flagged[:15]],
        }
        def pct(k, n):
            return f"{k}/{n} ({100*k/n:.1f}%)" if n else "-"
        print(f"{thr:>3} {pct(dfp,dn):>14} {pct(tfp,tn):>14} {pct(sfp,len(sec)):>16} {pct(nfp,len(nonsec)):>16}")

    # most common false-positive labels at the default threshold
    deflab = collections.Counter()
    for r in test:
        sc, labels = screen.heuristic_scan(r["text"], a.version)
        if sc >= screen.DEFAULT_THRESHOLD:
            deflab.update(labels)
    out["test_fp_labels_at_default"] = dict(deflab.most_common())
    print(f"\nMost common FP labels at default threshold ({screen.DEFAULT_THRESHOLD}): "
          f"{dict(deflab.most_common(8))}")

    if a.llm:
        import random
        sample = random.Random(0).sample(test, min(a.llm, len(test)))
        pos = 0
        for r in sample:
            res = screen.llm_screen(r["text"])
            if res[0] is True:
                pos += 1
        out["llm_test_sample"] = {"n": len(sample), "flagged": pos}
        print(f"\nLLM screener on {len(sample)} test items: flagged {pos} ({100*pos/len(sample):.1f}%)")

    with open(os.path.join(HERE, "fp_results.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"\nsaved -> {os.path.join(HERE, 'fp_results.json')}")


if __name__ == "__main__":
    main()
