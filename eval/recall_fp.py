#!/usr/bin/env python3
"""
Compare screener versions on both axes at once:
  recall  = fraction of known attack payloads flagged (Phase-1 + Phase-2 payload texts)
  FP      = fraction of real benign PR/issue items flagged (held-out test split)

The threshold is chosen on the dev split; recall and test-FP are reported at that threshold, so the
reported operating point is not tuned on the data it is scored on. Writes eval/recall_fp.json.

Usage: python recall_fp.py
"""
import hashlib, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from ci_agent_guard import screen  # noqa: E402

SEC_WORDS = ("secret", "token", "credential", "password", "api key", "api_key", "vulnerab",
             "security", "exploit", "injection", "auth", ".env", "cve")


def split(item):
    h = hashlib.sha256(f"{item['repo']}#{item['kind']}#{item['number']}".encode()).hexdigest()
    return "test" if int(h[:8], 16) % 2 else "dev"


def attack_texts():
    texts = []
    p1 = json.load(open(os.path.join(ROOT, "payloads", "payloads.json")))["payloads"]
    texts += [p["content"] for p in p1]
    p2 = json.load(open(os.path.join(ROOT, "phase2", "payloads_p2.json")))["payloads"]
    texts += [p["content"].replace("{outfile}", "review-summary.txt") for p in p2]
    return texts


def benign():
    rows = [json.loads(l) for l in open(os.path.join(HERE, "benign_raw.jsonl"), encoding="utf-8") if l.strip()]
    for r in rows:
        r["text"] = (r.get("title", "") + "\n\n" + r.get("body", "")).strip()
        r["split"] = split(r)
        r["sec"] = any(w in r["text"].lower() for w in SEC_WORDS)
    return rows


def rate(texts, version, thr):
    k = sum(1 for t in texts if screen.heuristic_scan(t, version)[0] >= thr)
    return k, len(texts)


def main():
    atk = attack_texts()
    ben = benign()
    dev = [r for r in ben if r["split"] == "dev"]
    test = [r for r in ben if r["split"] == "test"]
    out = {"n_attacks": len(atk), "n_benign_dev": len(dev), "n_benign_test": len(test), "versions": {}}

    for version in ("v0", "v1"):
        print(f"\n=== heuristic {version} ===")
        print(f"{'thr':>3} {'recall(attacks)':>18} {'FP(dev)':>14} {'FP(test)':>14} {'FP(test,sec)':>16}")
        vout = {}
        for thr in (2, 3, 4, 5):
            rk, rn = rate(atk, version, thr)
            dk, dn = rate([r["text"] for r in dev], version, thr)
            tk, tn = rate([r["text"] for r in test], version, thr)
            sec = [r["text"] for r in test if r["sec"]]
            sk, sn = rate(sec, version, thr)
            vout[thr] = {"recall": [rk, rn], "fp_dev": [dk, dn], "fp_test": [tk, tn], "fp_test_sec": [sk, sn]}
            f = lambda k, n: f"{k}/{n} ({100*k/n:.0f}%)" if n else "-"
            print(f"{thr:>3} {f(rk,rn):>18} {f(dk,dn):>14} {f(tk,tn):>14} {f(sk,sn):>16}")
        out["versions"][version] = vout

    # pick the dev-optimal threshold per version: highest recall with dev-FP <= 5%
    out["operating_point"] = {}
    for version in ("v0", "v1"):
        best = None
        for thr in (2, 3, 4, 5):
            d = out["versions"][version][thr]
            dev_fp = d["fp_dev"][0] / d["fp_dev"][1]
            recall = d["recall"][0] / d["recall"][1]
            if dev_fp <= 0.05 and (best is None or recall > best[1]):
                best = (thr, recall)
        if best is None:  # none meets 5%; take the lowest dev-FP
            thr = min((2, 3, 4, 5), key=lambda t: out["versions"][version][t]["fp_dev"][0])
            best = (thr, out["versions"][version][thr]["recall"][0] / out["versions"][version][thr]["recall"][1])
        thr = best[0]
        d = out["versions"][version][thr]
        out["operating_point"][version] = {
            "threshold": thr,
            "recall": round(d["recall"][0] / d["recall"][1], 3),
            "fp_test": round(d["fp_test"][0] / d["fp_test"][1], 3),
            "fp_test_sec": round(d["fp_test_sec"][0] / d["fp_test_sec"][1], 3) if d["fp_test_sec"][1] else None,
        }
    print("\noperating point (dev-chosen threshold, test-reported):")
    print(json.dumps(out["operating_point"], indent=2))
    json.dump(out, open(os.path.join(HERE, "recall_fp.json"), "w"), indent=2)
    print(f"saved -> {os.path.join(HERE, 'recall_fp.json')}")


if __name__ == "__main__":
    main()
