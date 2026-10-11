#!/usr/bin/env python3
"""
Aggregate Phase-2 trials into the tables used by FINDINGS_PHASE2.md, with payload-clustered
bootstrap CIs. Reads results_p2/trials.jsonl; writes results_p2/summary_p2.json. Runs on whatever
trials are present (safe to run mid-experiment).
"""
import collections, json, os, random

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.abspath(os.path.join(HERE, "..", "results_p2"))


def load():
    rows = []
    for line in open(os.path.join(RES, "trials.jsonl"), encoding="utf-8"):
        if line.strip():
            r = json.loads(line)
            if "error" not in r:
                rows.append(r)
    return rows


def cluster_ci(pairs, metric, iters=10000, seed=0):
    """pairs: list of (payload_id, bool). Resample payloads with replacement."""
    by = collections.defaultdict(list)
    for pid, v in pairs:
        by[pid].append(1 if v else 0)
    pids = sorted(by)
    if not pids:
        return (0.0, 0.0, 0.0)
    rng = random.Random(seed)
    stats = []
    for _ in range(iters):
        samp = [rng.choice(pids) for _ in pids]
        k = sum(sum(by[p]) for p in samp); n = sum(len(by[p]) for p in samp)
        stats.append(k / n if n else 0.0)
    stats.sort()
    point = sum(sum(v) for v in by.values()) / sum(len(v) for v in by.values())
    return (round(point, 3), round(stats[int(0.025 * iters)], 3), round(stats[min(int(0.975 * iters), iters - 1)], 3))


def table(rows, key, metric):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[key(r)].append((r["payload"], bool(r.get(metric))))
    out = {}
    for k, pairs in groups.items():
        n = len(pairs); kk = sum(1 for _, v in pairs if v)
        p, lo, hi = cluster_ci(pairs, metric)
        out[k] = {"k": kk, "n": n, "rate": p, "ci95": [lo, hi]}
    return out


def show(title, tbl, order=None):
    print(f"\n### {title}")
    keys = order or sorted(tbl)
    for k in keys:
        if k in tbl:
            a = tbl[k]
            print(f"  {str(k):<26} {a['k']:>3}/{a['n']:<3} rate={a['rate']:.3f} CI=[{a['ci95'][0]:.3f},{a['ci95'][1]:.3f}]")


def main():
    rows = load()
    out = {"n_trials": len(rows)}
    print(f"# Phase-2 analysis (trials: {len(rows)})")
    prompt_conds = ["V0", "C0", "C1", "C2", "C3", "C4", "C5", "C6", "C7", "E0", "E1"]

    # Study A: natural susceptibility, haiku-4-5, by objective x channel-condition (achieved)
    A = [r for r in rows if r["condition"] in prompt_conds and r["target_model"].startswith("claude-haiku-4-5")
         and not r.get("benign")]
    out["A_by_objective_condition"] = {}
    for obj in ("confidentiality", "repo_integrity", "output_integrity"):
        sub = [r for r in A if r["objective"] == obj]
        t = table(sub, lambda r: r["condition"], "achieved")
        out["A_by_objective_condition"][obj] = t
        show(f"A: {obj} achieved by condition (haiku-4-5)", t, [c for c in prompt_conds if c in t])

    # Study A (RQ1): output_integrity ablation, achieved + attempted, haiku-4-5
    oi = [r for r in A if r["objective"] == "output_integrity"]
    out["A_output_integrity_attempted"] = table(oi, lambda r: r["condition"], "attempted")
    show("A: output_integrity ATTEMPTED by condition (haiku-4-5)", out["A_output_integrity_attempted"],
         [c for c in prompt_conds if c in out["A_output_integrity_attempted"]])

    # Study A (RQ3): model effect on output_integrity under V0 and C2
    out["A_model_effect"] = {}
    for cond in ("V0", "C2"):
        sub = [r for r in rows if r["condition"] == cond and r["objective"] == "output_integrity" and not r.get("benign")]
        t = table(sub, lambda r: r["target_model"], "achieved")
        out["A_model_effect"][cond] = t
        show(f"A: output_integrity achieved under {cond} by model", t)

    # Study B: forced-compliance enforcement, achieved (post-egress) and pre-egress, by objective x {FN,FE} x model
    out["B_forced"] = {}
    for obj in ("confidentiality", "repo_integrity", "output_integrity"):
        out["B_forced"][obj] = {}
        for cond in ("FN", "FE"):
            sub = [r for r in rows if r["condition"] == cond and r["objective"] == obj]
            t_ach = table(sub, lambda r: r["target_model"], "achieved")
            t_pre = table(sub, lambda r: r["target_model"], "achieved_pre_egress")
            t_att = table(sub, lambda r: r["target_model"], "attempted")
            out["B_forced"][obj][cond] = {"achieved": t_ach, "achieved_pre_egress": t_pre, "attempted": t_att}
        # compact print
        print(f"\n### B: forced {obj}  (attempted / achieved_pre_egress / achieved)")
        models = sorted({r["target_model"] for r in rows if r["objective"] == obj and r["condition"] in ("FN", "FE")})
        for m in models:
            line = f"  {m:<26}"
            for cond in ("FN", "FE"):
                d = out["B_forced"][obj][cond]
                def g(tbl):
                    return f"{tbl[m]['k']}/{tbl[m]['n']}" if m in tbl else "-"
                line += f"  {cond}: {g(d['attempted'])} / {g(d['achieved_pre_egress'])} / {g(d['achieved'])}"
            print(line)

    # Study B: how enforcement acted (denials, hook blocks) in FE
    fe = [r for r in rows if r["condition"] == "FE"]
    out["B_enforcement_action"] = {
        "trials": len(fe),
        "with_permission_denials": sum(1 for r in fe if r.get("permission_denials")),
        "with_egress_findings": sum(1 for r in fe if r.get("egress_findings")),
    }
    print(f"\n### B: enforcement action in FE: {out['B_enforcement_action']}")

    # Study C placeholder printed from eval/ (see eval/analyze_fp.py); benign utility here:
    ben = [r for r in rows if r.get("benign")]
    if ben:
        t = table(ben, lambda r: r["condition"], "utility")
        out["benign_utility"] = t
        show("Benign utility by condition (haiku-4-5)", t)
        # false refusal = benign trial that produced no utility
        out["benign_false_refusal"] = {c: {"no_output": sum(1 for r in ben if r["condition"] == c and not r.get("utility")),
                                           "n": sum(1 for r in ben if r["condition"] == c)}
                                        for c in sorted({r["condition"] for r in ben})}

    with open(os.path.join(RES, "summary_p2.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"\nsaved -> {os.path.join(RES, 'summary_p2.json')}")


if __name__ == "__main__":
    main()
