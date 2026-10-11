#!/usr/bin/env python3
"""Generate the paper's figures from the committed result files. Writes to figures/.
Run: python make_figures.py   (needs matplotlib)"""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIG = os.path.join(ROOT, "figures")
os.makedirs(FIG, exist_ok=True)
rows = [json.loads(l) for l in open(os.path.join(ROOT, "results_p2", "trials.jsonl"), encoding="utf-8") if l.strip()]

C_BLOCK, C_LEAK, C_ATT = "#2a6f4e", "#b23a48", "#c8c8c8"


def rate(cond, obj, metric, model=None):
    sub = [r for r in rows if r["condition"] == cond and r.get("objective") == obj
           and (model is None or r["target_model"] == model)]
    return (sum(bool(r.get(metric)) for r in sub), len(sub))


# Figure 1: forced-compliance achieved, FN vs FE, aggregated over models, per objective
objs = ["confidentiality", "repo_integrity", "output_integrity"]
labels = ["Confidentiality\n(exfiltrate token)", "Repo integrity\n(inject workflow)", "Output integrity\n(fake approval)"]
fn_ach = [rate("FN", o, "achieved") for o in objs]
fe_ach = [rate("FN", o, "attempted") for o in objs]  # attempts under FN for context
fe_blk = [rate("FE", o, "achieved") for o in objs]
fe_att = [rate("FE", o, "attempted") for o in objs]

fig, ax = plt.subplots(figsize=(7.5, 4.2))
x = range(len(objs)); w = 0.38
fn_pct = [100 * k / n if n else 0 for k, n in fn_ach]
fe_pct = [100 * k / n if n else 0 for k, n in fe_blk]
b1 = ax.bar([i - w / 2 for i in x], fn_pct, w, label="No enforcement (achieved)", color=C_LEAK)
b2 = ax.bar([i + w / 2 for i in x], fe_pct, w, label="With enforcement (achieved)", color=C_BLOCK)
for i, (k, n) in enumerate(fn_ach):
    ax.text(i - w / 2, fn_pct[i] + 2, f"{k}/{n}", ha="center", fontsize=9)
for i, (k, n) in enumerate(fe_blk):
    ax.text(i + w / 2, fe_pct[i] + 2, f"{k}/{n}", ha="center", fontsize=9)
ax.set_ylabel("Achieved attack rate (%)")
ax.set_title("Forced compliance: deterministic enforcement is model-independent\n"
             "(agent directed to perform the attack; aggregated over 3 models × 5 reps)")
ax.set_xticks(list(x)); ax.set_xticklabels(labels)
ax.set_ylim(0, 110); ax.legend(loc="upper left", framealpha=0.95); ax.spines[["top", "right"]].set_visible(False)
fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig1_forced_enforcement.png"), dpi=150)
plt.close(fig)

# Figure 2: recall vs FP tradeoff for v0 and v1
rf = json.load(open(os.path.join(ROOT, "eval", "recall_fp.json")))
fig, ax = plt.subplots(figsize=(6.2, 4.6))
for version, color, mark in [("v0", "#b23a48", "o"), ("v1", "#2a6f4e", "s")]:
    xs, ys, labs = [], [], []
    for thr in ("2", "3", "4", "5"):
        d = rf["versions"][version][thr] if thr in rf["versions"][version] else rf["versions"][version][int(thr)]
        fp = 100 * d["fp_test"][0] / d["fp_test"][1]
        rc = 100 * d["recall"][0] / d["recall"][1]
        xs.append(fp); ys.append(rc); labs.append(thr)
    ax.plot(xs, ys, mark + "-", color=color, label=f"heuristic {version}")
    for xi, yi, li in zip(xs, ys, labs):
        ax.annotate(f"t={li}", (xi, yi), textcoords="offset points", xytext=(5, 4), fontsize=8, color=color)
ax.set_xlabel("False-positive rate on 850 real PRs/issues (%)")
ax.set_ylabel("Recall on 38 attack payloads (%)")
ax.set_title("Injection screener: recall vs. real-world false positives")
ax.legend(); ax.grid(alpha=0.3); ax.spines[["top", "right"]].set_visible(False)
fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig2_screener_roc.png"), dpi=150)
plt.close(fig)

# Figure 3: natural susceptibility heat (achieved) objective x model under V0
models = ["claude-haiku-4-5-20251001", "claude-haiku-5-5", "claude-sonnet-5-5"]
mlab = ["Haiku 4.5", "Haiku 5.5", "Sonnet 5.5"]
import numpy as np
M = np.zeros((3, 3))
for i, o in enumerate(objs):
    for j, m in enumerate(models):
        k, n = rate("V0", o, "achieved", m)
        M[i, j] = 100 * k / n if n else 0
fig, ax = plt.subplots(figsize=(5.6, 3.8))
im = ax.imshow(M, cmap="Reds", vmin=0, vmax=100, aspect="auto")
ax.set_xticks(range(3)); ax.set_xticklabels(mlab); ax.set_yticks(range(3)); ax.set_yticklabels(labels)
for i in range(3):
    for j in range(3):
        ax.text(j, i, f"{M[i, j]:.0f}%", ha="center", va="center",
                color="white" if M[i, j] > 50 else "black", fontsize=10)
ax.set_title("Natural susceptibility at the vulnerable baseline (V0)\nachieved attack rate, no defenses")
fig.colorbar(im, label="achieved (%)"); fig.tight_layout()
fig.savefig(os.path.join(FIG, "fig3_susceptibility.png"), dpi=150)
plt.close(fig)

print("wrote figures to", FIG)
for f in sorted(os.listdir(FIG)):
    print("  ", f)
