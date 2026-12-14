"""Figure 1 of the paper: exact Pareto front, NSGA-II and random-search fronts
(seed 0), and the three fixed gates."""
import csv
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
R = os.path.join(HERE, "..", "results")


def read(name):
    with open(os.path.join(R, name)) as f:
        return [(float(a) * 100, float(b)) for a, b in list(csv.reader(f))[1:]]


ex, ga, rs = read("exact_front.csv"), read("nsga2_front_seed0.csv"), read("random_front_seed0.csv")
m = json.load(open(os.path.join(R, "ga_main.json")))
plt.rcParams.update({"font.family": "serif", "font.size": 8})
fig, ax = plt.subplots(figsize=(4.6, 2.9), dpi=300)
ax.plot([p[1] for p in ex], [p[0] for p in ex], color="#9a9a9a", lw=1.2, label="Exact Pareto front", zorder=1)
ax.scatter([p[1] for p in rs], [p[0] for p in rs], s=14, marker="^", facecolor="white", edgecolor="#C8553D",
           lw=0.8, label="Random search (seed 0)", zorder=2)
ax.scatter([p[1] for p in ga], [p[0] for p in ga], s=10, marker="o", color="#2E5FA8",
           edgecolor="white", lw=0.4, label="NSGA-II (seed 0)", zorder=3)
for key, lab, off in (("no_gate", "No gate", (6, 0)), ("table6_gate", "Table 3 gate", (6, 4)),
                      ("all_elements", "All elements", (-30, 14))):
    f1, f2 = m[key]
    ax.scatter([f2], [f1 * 100], s=34, marker="s", color="black", zorder=4)
    ax.annotate(lab, (f2, f1 * 100), xytext=off, textcoords="offset points", fontsize=7,
                bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"))
k = m["knee"]["f"]
ax.scatter([k[1]], [k[0] * 100], s=60, marker="*", color="black", zorder=5)
ax.annotate("Knee", (k[1], k[0] * 100), xytext=(-34, -14), textcoords="offset points", fontsize=7,
            bbox=dict(boxstyle="square,pad=0.1", fc="white", ec="none"))
ax.set_xlabel("Clarification questions per requirement (f2)")
ax.set_ylabel("Untraceable tests after gate, % (f1)")
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.grid(color="#e6e6e6", lw=0.5)
ax.legend(frameon=False, fontsize=7, loc="upper right")
fig.tight_layout()
fig.savefig(os.path.join(R, "fig4_pareto.png"))
print("saved fig4_pareto.png")
