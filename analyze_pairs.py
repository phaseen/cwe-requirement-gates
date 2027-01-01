"""Requirement-level robustness check of the clarity effect.

The 15 vague/clear requirement pairs are the units that were manipulated, so this
script resamples whole pairs (percentile bootstrap, 20,000 resamples) and runs an
exact two-sided sign-flip test on the 15 within-pair differences in hallucination rate.
Place it beside analyze.py in the replication package and run: python analyze_pairs.py
"""
import itertools
from collections import defaultdict
import numpy as np
import analyze as an

H = "HALLUCINATED"


def main():
    key = an.load_key()
    r1 = an.load_rater("rater1_180.filled.xlsx", key)
    r2 = an.load_rater("rater2_180.filled.xlsx", key)
    cons, judge = an.load_consensus(key), an.load_judge()
    sets = {
        "both raters": [(d, d["label"] == H and r2[t]["label"] == H) for t, d in r1.items()],
        "rater 1": [(d, d["label"] == H) for d in r1.values()],
        "rater 2": [(d, d["label"] == H) for d in r2.values()],
        "consensus": [(d, cons.get(t, d["label"]) == H) for t, d in r1.items()],
        "judge (720)": [(d, d["label"] == H) for d in judge.values()],
    }
    for name, rows in sets.items():
        c = defaultdict(lambda: [0, 0, 0, 0])  # vague hits, vague n, clear hits, clear n
        for d, y in rows:
            i = 0 if d["condition"] == "vague" else 2
            c[(d["cwe"], d["pair"])][i] += y
            c[(d["cwe"], d["pair"])][i + 1] += 1
        a = np.array([c[k] for k in sorted(c)], float)
        rate = lambda x: x[..., 0] / x[..., 1] - x[..., 2] / x[..., 3]
        diff = rate(a)
        idx = np.random.default_rng(2027).integers(0, len(a), (20000, len(a)))
        lo, hi = np.percentile(rate(a[idx].sum(1)), [2.5, 97.5])
        signs = np.array(list(itertools.product((-1, 1), repeat=len(a))))
        p = (np.abs(signs @ diff) >= abs(diff.sum()) - 1e-9).mean()
        print(f"{name:12s} {len(a)} pairs: effect {100 * rate(a.sum(0)):.1f} points, pair-bootstrap 95% CI "
              f"[{100 * lo:.1f}, {100 * hi:.1f}]; pairs higher/equal/lower when vague "
              f"{(diff > 0).sum()}/{(diff == 0).sum()}/{(diff < 0).sum()}; exact sign-flip p = {p:.5f}")


if __name__ == "__main__":
    main()
