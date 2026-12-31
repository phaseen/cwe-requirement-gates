"""Evolutionary optimisation of the CWE-specific requirement gate.

Runs NSGA-II and a random-search baseline with equal evaluation budgets over
30 seeds, computes the exact Pareto front by exhaustive per-CWE enumeration,
compares against the fixed gates (none / Table-6 / all elements), and runs a
calibration sensitivity analysis. Writes results/*.json, results/*.csv.
"""
import csv
import json
import os

import numpy as np
from scipy.stats import wilcoxon

import nsga2
from common import ASSUMED_WEIGHTS, CLEAR_SETS, CWES, ELEMENTS, LABEL_SETS
from simulation import Problem, calibrate, load_backlog

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "results")
POP, GENS, SEEDS = 100, 100, 30
BUDGET = POP * (GENS + 1)


def nondominated(points):
    pts = sorted(set(points))
    front, best2 = [], float("inf")
    for p in pts:  # sorted by f1 then f2
        if p[1] < best2 - 1e-12:
            front.append(p)
            best2 = p[1]
    return front


def exact_front(prob):
    """Pareto front of the mean over CWEs, by Minkowski combination with pruning."""
    acc = {(0.0, 0.0): ()}
    for k in CWES:
        nxt = {}
        for (a1, a2), ms in acc.items():
            for m in range(2 ** len(ELEMENTS)):
                f1, f2 = prob.table[k][m]
                key = (a1 + f1 / len(CWES), a2 + f2 / len(CWES))
                nxt.setdefault(key, ms + (m,))
        keep = set(nondominated(list(nxt.keys())))
        acc = {p: nxt[p] for p in keep}
    return sorted(acc.items())


def hv(front, ref):
    f = sorted(p for p in front if p[0] < ref[0] and p[1] < ref[1])
    area, prev2 = 0.0, ref[1]
    for p in nondominated(f):
        area += (ref[0] - p[0]) * (prev2 - p[1])
        prev2 = p[1]
    return area


def igd(ref_front, front, scale):
    R = np.array(ref_front) / scale
    A = np.array(front) / scale
    return float(np.mean([np.min(np.linalg.norm(A - r, axis=1)) for r in R]))


def random_search(prob, seed):
    rng = np.random.default_rng(10_000 + seed)
    X = rng.integers(0, 2, size=(BUDGET, prob.n_bits))
    return nondominated([prob.evaluate(x) for x in X])


def masks_to_sets(ms):
    return {k: [ELEMENTS[j] for j in range(len(ELEMENTS)) if m >> j & 1] for k, m in zip(CWES, ms)}


def study(mode, floor, seeds, backlog, weights=None, label_set="both_raters"):
    counts, n = LABEL_SETS[label_set]
    lam = calibrate(mode, floor, weights, counts, n)
    prob = Problem(backlog, lam, floor)
    ex = exact_front(prob)
    EF = [p for p, _ in ex]
    none = prob.evaluate(np.zeros(prob.n_bits, dtype=int))
    allg = prob.evaluate(np.ones(prob.n_bits, dtype=int))
    t6 = prob.evaluate(prob.chromosome(CLEAR_SETS))
    ref = (none[0] + 0.01, allg[1] + 0.1)
    scale = np.array([none[0] - min(p[0] for p in EF), allg[1]])
    hv_ex = hv(EF, ref)
    ga_hv, rs_hv, ga_igd, rs_igd, ga_hit = [], [], [], [], []
    ga_front0 = rs_front0 = None
    exset = {(round(a, 9), round(b, 9)) for a, b in EF}
    for s in seeds:
        _, FG = nsga2.run(prob, POP, GENS, seed=s)
        FG = nondominated(FG)
        FR = random_search(prob, s)
        if ga_front0 is None:
            ga_front0, rs_front0 = FG, FR
        ga_hv.append(hv(FG, ref) / hv_ex); rs_hv.append(hv(FR, ref) / hv_ex)
        ga_igd.append(igd(EF, FG, scale)); rs_igd.append(igd(EF, FR, scale))
        ga_hit.append(sum((round(a, 9), round(b, 9)) in exset for a, b in FG) / len(EF))
    # knee: closest exact-front point to the ideal in normalised space
    ideal = np.array([min(p[0] for p in EF), 0.0])
    d = [np.linalg.norm((np.array(p) - ideal) / scale) for p in EF]
    knee_i = int(np.argmin(d))
    knee_p, knee_m = ex[knee_i]
    # best exact-front point at no more burden than the Table-6 gate
    cand = [(p, m) for p, m in ex if p[1] <= t6[1] + 1e-12]
    best_t6 = min(cand, key=lambda pm: pm[0][0])
    res = {
        "mode": mode, "floor": floor, "label_set": label_set,
        "absent_weights": ("assumed" if weights == ASSUMED_WEIGHTS else "uniform") if weights else "derived", "n_seeds": len(seeds), "budget": BUDGET,
        "exact_front_size": len(EF),
        "no_gate": none, "table6_gate": t6, "all_elements": allg,
        "knee": {"f": knee_p, "checklist": masks_to_sets(knee_m)},
        "best_at_table6_burden": {"f": best_t6[0], "checklist": masks_to_sets(best_t6[1])},
        "ga_hv_ratio": [float(np.mean(ga_hv)), float(np.std(ga_hv, ddof=1))],
        "rs_hv_ratio": [float(np.mean(rs_hv)), float(np.std(rs_hv, ddof=1))],
        "ga_igd": [float(np.mean(ga_igd)), float(np.std(ga_igd, ddof=1))],
        "rs_igd": [float(np.mean(rs_igd)), float(np.std(rs_igd, ddof=1))],
        "ga_exact_points_found": [float(np.mean(ga_hit)), float(np.std(ga_hit, ddof=1))],
        "ga_runs_full_front": int(sum(h == 1.0 for h in ga_hit)),
        "wilcoxon_hv_p": float(wilcoxon(ga_hv, rs_hv).pvalue) if len(seeds) > 5 else None,
    }
    return res, EF, ga_front0, rs_front0, lam


def main():
    os.makedirs(OUT, exist_ok=True)
    backlog = load_backlog()
    main_res, EF, G0, R0, lam = study("pooled", 0.10, range(SEEDS), backlog)
    with open(os.path.join(OUT, "ga_main.json"), "w") as f:
        json.dump(main_res, f, indent=2)
    with open(os.path.join(OUT, "calibrated_lambda.json"), "w") as f:
        json.dump({str(k): {e: round(v, 4) for e, v in lam[k].items()} for k in lam}, f, indent=2)
    for name, pts in (("exact_front.csv", EF), ("nsga2_front_seed0.csv", G0), ("random_front_seed0.csv", R0)):
        with open(os.path.join(OUT, name), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["f1_untraceable_share", "f2_questions_per_req"]); w.writerows(pts)
    sens = []
    for mode in ("pooled", "per_cwe"):
        for floor in (0.05, 0.10, 0.20):
            r, *_ = study(mode, floor, range(10), backlog)
            sens.append(r)
    for w in ({e: 1.0 for e in ELEMENTS}, ASSUMED_WEIGHTS):
        r, *_ = study("pooled", 0.10, range(10), backlog, weights=w)
        sens.append(r)
    for ls in ("rater1", "rater2", "judge_720"):
        r, *_ = study("pooled", 0.10, range(10), backlog, label_set=ls)
        sens.append(r)
    with open(os.path.join(OUT, "ga_sensitivity.json"), "w") as f:
        json.dump(sens, f, indent=2)
    print(json.dumps(main_res, indent=2))
    for r in sens:
        print(r["mode"], r["floor"], r["label_set"], r["absent_weights"], "front", r["exact_front_size"], "GA HV", [round(x, 4) for x in r["ga_hv_ratio"]],
              "RS HV", [round(x, 4) for x in r["rs_hv_ratio"]], "T6", [round(x, 3) for x in r["table6_gate"]],
              "best@T6", [round(x, 3) for x in r["best_at_table6_burden"]["f"]],
              "knee", [round(x, 3) for x in r["knee"]["f"]], r["knee"]["checklist"])


if __name__ == "__main__":
    main()
