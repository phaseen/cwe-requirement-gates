"""Reproduce the pilot statistics (Tables 2 and 4, ablation, leave-one-CWE-out).

Reads data/SYNTHETIC_pilot_tests.csv by default (per-cell counts identical to
the paper). Pass another CSV with the same columns to score original data:
    python pilot_stats.py path/to/tests.csv
"""
import csv
import json
import os
import sys
from math import sqrt

from scipy.stats import binomtest, fisher_exact

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "..", "data", "SYNTHETIC_pilot_tests.csv")
OUT = os.path.join(HERE, "..", "results")


def wilson(x, n, z=1.96):
    p = x / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return round(100 * (c - h) / d, 1), round(100 * (c + h) / d, 1)


def main(path):
    with open(path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    cwes = sorted({r["cwe"] for r in rows}, key=lambda s: ["CWE-89", "CWE-79", "CWE-639", "CWE-502", "CWE-327"].index(s))
    cell = {}
    for c in cwes:
        for cond in ("vague", "clear"):
            sub = [r for r in rows if r["cwe"] == c and r["condition"] == cond]
            cell[(c, cond)] = (sum(r["label"] == "HALLUCINATED" for r in sub), len(sub))
    out = {"per_cwe": [], "pooled": {}, "ablation": {}, "leave_one_out": []}
    for c in cwes:
        (xv, nv), (xc, nc) = cell[(c, "vague")], cell[(c, "clear")]
        out["per_cwe"].append({"cwe": c, "vague": f"{xv}/{nv}", "clear": f"{xc}/{nc}",
                               "vague_pct": round(100 * xv / nv, 1), "vague_ci": wilson(xv, nv),
                               "clear_pct": round(100 * xc / nc, 1), "clear_ci": wilson(xc, nc),
                               "delta_pp": round(100 * (xv / nv - xc / nc), 1),
                               "rel_red_pct": round(100 * (xv / nv - xc / nc) / (xv / nv), 1) if xv else None})
    XV = sum(cell[(c, "vague")][0] for c in cwes); NV = sum(cell[(c, "vague")][1] for c in cwes)
    XC = sum(cell[(c, "clear")][0] for c in cwes); NC = sum(cell[(c, "clear")][1] for c in cwes)
    odds, p = fisher_exact([[XV, NV - XV], [XC, NC - XC]])
    wins = sum(cell[(c, "vague")][0] > cell[(c, "clear")][0] for c in cwes)
    nonties = sum(cell[(c, "vague")][0] != cell[(c, "clear")][0] for c in cwes)
    out["pooled"] = {"vague": f"{XV}/{NV}", "vague_pct": round(100 * XV / NV, 1), "vague_ci": wilson(XV, NV),
                     "clear": f"{XC}/{NC}", "clear_pct": round(100 * XC / NC, 1), "clear_ci": wilson(XC, NC),
                     "delta_pp": round(100 * (XV / NV - XC / NC), 1),
                     "rel_red_pct": round(100 * (XV / NV - XC / NC) / (XV / NV), 1),
                     "fisher_odds_ratio": round(odds, 2), "fisher_p": round(p, 3),
                     "sign_test_p": round(binomtest(wins, nonties).pvalue, 3)}
    # Ablation of gate components (Eq. 7): A none, B G1, C G2, D G1+G2
    out["ablation"] = {
        "A_no_gate": {"AHR": f"{XV}/{NV}", "HRL": f"0/{NV}", "Y": f"{NV - XV}/{NV}"},
        "B_G1_only": {"AHR": f"{XC}/{NC}", "HRL": f"0/{NC}", "Y": f"{NC - XC}/{NC}"},
        "C_G2_only": {"AHR": f"0/{NV}", "HRL": f"{XV}/{NV}", "Y": f"{NV - XV}/{NV}"},
        "D_G1_G2": {"AHR": f"0/{NC}", "HRL": f"{XC}/{NC}", "Y": f"{NC - XC}/{NC}"},
    }
    for c in cwes:
        xv = XV - cell[(c, "vague")][0]; nv = NV - cell[(c, "vague")][1]
        xc = XC - cell[(c, "clear")][0]; nc = NC - cell[(c, "clear")][1]
        _, pl = fisher_exact([[xv, nv - xv], [xc, nc - xc]])
        out["leave_one_out"].append({"removed": c, "vague": f"{xv}/{nv}", "vague_ci": wilson(xv, nv),
                                     "clear": f"{xc}/{nc}", "clear_ci": wilson(xc, nc),
                                     "delta_pp": round(100 * (xv / nv - xc / nc), 1),
                                     "rel_red_pct": round(100 * (xv / nv - xc / nc) / (xv / nv), 1),
                                     "fisher_p": round(pl, 3)})
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "pilot_stats.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out["pooled"], indent=2))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT)
