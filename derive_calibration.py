"""Derive the optimisation calibration from the human labels (replaces the
assumed values of the earlier pilot).

Writes optimisation/data/calibration_from_study.json with, for each label set
(both raters agree / Rater 1 / Rater 2 / LLM judge on all 720 tests):
  counts[cwe] = {"V": hallucinated vague tests, "C": hallucinated clear tests}
  n_per_cell  = tests per CWE and condition
and absent-element weights derived from the H1 to H4 types the two raters gave
to hallucinated clear-condition tests:
  H1 (unnamed component) and H4 (side process) -> SCOPE
  H2 (policy value)                             -> PARAM
  H3 (response detail)                          -> STATUS and BODY, half each
MECH, TRIG and CWEREF keep a small base weight (0.05).
"""
import json
import pathlib
from collections import Counter

import analyze as A

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "optimisation" / "data" / "calibration_from_study.json"
CWE_NUM = {"CWE-89": 89, "CWE-79": 79, "CWE-639": 639, "CWE-502": 502, "CWE-327": 327}


def counts(labels):
    c = {k: {"V": 0, "C": 0} for k in CWE_NUM.values()}
    n = Counter()
    for d in labels.values():
        k, cond = CWE_NUM[d["cwe"]], "V" if d["condition"] == "vague" else "C"
        n[(k, cond)] += 1
        c[k][cond] += d["label"] == "HALLUCINATED"
    sizes = set(n.values())
    assert len(sizes) == 1, sizes
    return c, sizes.pop()


def main():
    key = A.load_key()
    r1 = A.load_rater("rater1_180.filled.xlsx", key)
    r2 = A.load_rater("rater2_180.filled.xlsx", key)
    judge = A.load_judge()
    both = {t: dict(r1[t], label="HALLUCINATED" if r1[t]["label"] == r2[t]["label"] == "HALLUCINATED" else "TRACEABLE")
            for t in r1}
    sets = {}
    for name, lab in (("both_raters", both), ("rater1", r1), ("rater2", r2), ("judge_720", judge)):
        c, n = counts(lab)
        sets[name] = {"counts": {str(k): v for k, v in c.items()}, "n_per_cell": n}
    types = Counter()
    for r in (r1, r2):
        for d in r.values():
            if d["condition"] == "clear" and d["label"] == "HALLUCINATED":
                types.update(t for t in d["h_type"].split(";") if t)
    tot = sum(types.values())
    w = {"MECH": 0.05, "TRIG": 0.05, "CWEREF": 0.05,
         "SCOPE": (types["H1"] + types["H4"]) / tot,
         "PARAM": types["H2"] / tot,
         "STATUS": types["H3"] / tot / 2, "BODY": types["H3"] / tot / 2}
    out = {"label_sets": sets, "absent_weights": {k: round(v, 4) for k, v in w.items()},
           "h_type_counts_clear_condition": dict(types)}
    OUT.write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
