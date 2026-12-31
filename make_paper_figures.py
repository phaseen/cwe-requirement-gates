"""Figures for the SN Computer Science manuscript.

fig1.png  Hallucination rate (Wilson 95% CI) by condition for each label set
fig2.png  Per-CWE hallucination rate, vague vs clear (both raters agree)
fig3.png  Exact Pareto front, NSGA-II and random-search fronts, fixed gates
          (needs optimisation/results from optimisation/src/run_experiment.py)

Usage: python make_paper_figures.py OUT_DIR
"""
import csv
import json
import pathlib
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

import analyze as A  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
plt.rcParams.update({"font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
                     "mathtext.fontset": "stix", "font.size": 12})
CWES = ["CWE-89", "CWE-79", "CWE-639", "CWE-502", "CWE-327"]


def label_sets():
    key = A.load_key()
    r1 = A.load_rater("rater1_180.filled.xlsx", key)
    r2 = A.load_rater("rater2_180.filled.xlsx", key)
    judge = A.load_judge()
    both = {t: dict(r1[t], label="HALLUCINATED" if r1[t]["label"] == r2[t]["label"] == "HALLUCINATED"
                    else "TRACEABLE") for t in r1}
    cons = A.load_consensus(key) or {}
    consensus = {t: (r1[t] if r1[t]["label"] == r2[t]["label"] else dict(r1[t], label=cons[t]))
                 for t in r1} if cons else None
    out = {"Both raters": both, "Rater 1": r1, "Rater 2": r2}
    if consensus:
        out["Consensus"] = consensus
    out["LLM judge (720)"] = judge
    return out


def rate(labels, **filt):
    v = [d["label"] == "HALLUCINATED" for d in labels.values()
         if d["label"] and all(d[k] == x for k, x in filt.items())]
    return A.wilson(sum(v), len(v))


def fig_rates(sets, out):
    fig, ax = plt.subplots(figsize=(6.6, 3.6))
    names = list(sets)
    for j, (cond, col) in enumerate((("vague", "#e8683a"), ("clear", "#2b7bd6"))):
        xs, ys, lo, hi = [], [], [], []
        for i, n in enumerate(names):
            p, l, h = rate(sets[n], condition=cond)
            xs.append(i + (j - 0.5) * 0.36); ys.append(100 * p); lo.append(100 * (p - l)); hi.append(100 * (h - p))
        ax.bar(xs, ys, width=0.34, color=col, label=cond.capitalize() + " requirement")
        ax.errorbar(xs, ys, yerr=[lo, hi], fmt="none", ecolor="black", capsize=3, lw=1)
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names)
    ax.set_ylabel("Hallucinated tests (%)")
    ax.set_ylim(0, 105)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.15), ncol=2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.yaxis.grid(True, color="#dddddd")
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out / "fig1.png", dpi=220)
    plt.close(fig)


def fig_cwe(sets, out):
    both = sets["Both raters"]
    fig, ax = plt.subplots(figsize=(6.6, 3.4))
    for j, (cond, col) in enumerate((("vague", "#e8683a"), ("clear", "#2b7bd6"))):
        xs, ys, lo, hi = [], [], [], []
        for i, c in enumerate(CWES):
            p, l, h = rate(both, condition=cond, cwe=c)
            xs.append(i + (j - 0.5) * 0.36); ys.append(100 * p); lo.append(100 * (p - l)); hi.append(100 * (h - p))
        ax.bar(xs, ys, width=0.34, color=col, label=cond.capitalize())
        ax.errorbar(xs, ys, yerr=[lo, hi], fmt="none", ecolor="black", capsize=3, lw=1)
    ax.set_xticks(range(len(CWES)))
    ax.set_xticklabels(CWES)
    ax.set_ylabel("Hallucinated tests (%)")
    ax.set_ylim(0, 105)
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, 1.15), ncol=2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.yaxis.grid(True, color="#dddddd")
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out / "fig2.png", dpi=220)
    plt.close(fig)


def fig_pareto(out):
    res = HERE / "optimisation" / "results"
    main = json.loads((res / "ga_main.json").read_text())

    def pts(name):
        return [tuple(map(float, r)) for r in list(csv.reader(open(res / name)))[1:]]
    fig, ax = plt.subplots(figsize=(6.6, 4.0))
    ex = sorted(pts("exact_front.csv"))
    ax.plot([p[1] for p in ex], [100 * p[0] for p in ex], "-", color="#999999", lw=2, label="Exact Pareto front")
    g = pts("nsga2_front_seed0.csv")
    ax.scatter([p[1] for p in g], [100 * p[0] for p in g], s=16, color="#2b7bd6", label="NSGA-II (seed 0)", zorder=3)
    r = pts("random_front_seed0.csv")
    ax.scatter([p[1] for p in r], [100 * p[0] for p in r], s=16, marker="x", color="#e8683a", label="Random search (seed 0)", zorder=3)
    for k, lab, mk in (("no_gate", "No gate", "s"), ("table6_gate", "Hand-derived gate", "D"), ("all_elements", "All elements", "^")):
        f = main[k]
        ax.scatter(f[1], 100 * f[0], s=60, marker=mk, color="black", zorder=4)
        ax.annotate(lab, (f[1], 100 * f[0]), textcoords="offset points", xytext=(6, 4), fontsize=10)
    kf = main["knee"]["f"]
    ax.scatter(kf[1], 100 * kf[0], s=160, marker="*", color="#e8a000", edgecolor="black", zorder=5, label="Knee")
    ax.set_xlabel("Clarification questions per requirement")
    ax.set_ylabel("Expected untraceable tests (%)")
    ax.legend(frameon=False, fontsize=10)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out / "fig3.png", dpi=220)
    plt.close(fig)


if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    s = label_sets()
    fig_rates(s, out)
    fig_cwe(s, out)
    if (HERE / "optimisation" / "results" / "ga_main.json").exists():
        fig_pareto(out)
    print("figures written to", out)
