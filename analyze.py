"""Analysis for the CWE requirement-gates study (SN Computer Science).

Inputs (scoring/):
  blind/rater1_180.filled.xlsx   Rater 1 (human), 180 stratified tests
  blind/rater2_180.filled.xlsx   Rater 2 (human), same 180 tests  [optional until available]
  blind/KEY_do_not_open.csv      blind_id -> test_id, model, condition, cwe, pair, rep
  score_sheet_judge_us_openai_gpt_6_2_sol.csv   LLM judge (rubric v2), all 720 tests

Prints: hallucination rates with Wilson 95% intervals by condition and model
(human labels), the condition effect with a cluster bootstrap over calls,
a logistic GEE clustered by call, the reference effect (vague tests judged
against the clear requirement), h_type counts, Cohen's kappa between raters,
and the judge results on all 720 tests.

Usage: python analyze.py   (needs openpyxl, scipy, statsmodels, pandas)
"""
import csv
import math
import pathlib
import random
import re
from collections import Counter, defaultdict

import openpyxl

HERE = pathlib.Path(__file__).resolve().parent
BLIND = HERE / "scoring" / "blind"
JUDGE = HERE / "scoring" / "score_sheet_judge_us_openai_gpt_6_2_sol.csv"
SEED = 2027


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def kappa(a, b):
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0, po


def norm_label(v):
    v = str(v or "").strip().upper()
    return v if v in ("TRACEABLE", "HALLUCINATED") else ""


def norm_htype(v):
    """Mechanical clean-up only: separators and case; never changes a chosen type."""
    return ";".join(sorted(set(re.findall(r"H[1-4]", str(v or "").upper()))))


def load_key():
    return {r["blind_id"]: r for r in csv.DictReader(open(BLIND / "KEY_do_not_open.csv", encoding="utf-8"))}


def load_rater(name, key):
    f = BLIND / name
    if not f.exists():
        return None
    ws = openpyxl.load_workbook(f).worksheets[0]
    rows = list(ws.iter_rows(values_only=True))
    h = rows[0]
    out = {}
    for r in rows[1:]:
        if not r[0]:
            continue
        d = dict(zip(h, r))
        k = key[d["blind_id"]]
        out[k["test_id"]] = {"label": norm_label(d["label"]), "h_type": norm_htype(d["h_type"]),
                             "vs_clear": norm_label(d["label_vs_clear"]), **k}
    return out


def load_consensus(key):
    """Labels the two raters agreed in discussion for the tests they had labelled differently."""
    f = BLIND / "consensus_40.filled.xlsx"
    if not f.exists():
        return None
    ws = openpyxl.load_workbook(f)["Consensus"]
    rows = list(ws.iter_rows(values_only=True))
    h = rows[0]
    out = {}
    for r in rows[1:]:
        if not r[0]:
            continue
        d = dict(zip(h, r))
        label = norm_label(d["CONSENSUS_label"])
        if label not in ("HALLUCINATED", "TRACEABLE"):
            raise SystemExit(f"{d['blind_id']}: consensus label missing or invalid: {d['CONSENSUS_label']!r}")
        out[key[d["blind_id"]]["test_id"]] = label
    return out


MAIN_MODELS = ("sonnet", "nova-pro")   # the two human-rated models; any other run is a judge-only check


def load_judge(models=MAIN_MODELS):
    return {r["test_id"]: {"label": r["label"], "h_type": norm_htype(r["h_type"]),
                           "vs_clear": r["label_vs_clear"], "model": r["model"], "condition": r["condition"],
                           "cwe": r["cwe"], "pair": r["pair"], "rep": r["rep"]}
            for r in csv.DictReader(open(JUDGE, encoding="utf-8"))
            if r["label"] and (models is None or r["model"] in models)}


def call_id(t):
    """Tests from the same model call share everything except the trailing -tN."""
    return t.rsplit("-t", 1)[0]


def rates(labels, title):
    print(f"\n{title}")
    groups = defaultdict(list)
    for t, d in labels.items():
        if d["label"]:
            groups[(d["condition"], "all")].append(d["label"] == "HALLUCINATED")
            groups[(d["condition"], d["model"])].append(d["label"] == "HALLUCINATED")
    for (c, m), v in sorted(groups.items()):
        p, lo, hi = wilson(sum(v), len(v))
        print(f"  {c:6s} {m:9s} {sum(v):3d}/{len(v):3d} = {100 * p:5.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]")


def cluster_bootstrap(labels, reps=2000):
    by_call = defaultdict(list)
    for t, d in labels.items():
        if d["label"]:
            by_call[(d["condition"], call_id(t))].append(d["label"] == "HALLUCINATED")
    rng = random.Random(SEED)
    out = {}
    for cond in ("vague", "clear"):
        out[cond] = [v for (c, _), v in by_call.items() if c == cond]
    diffs = []
    for _ in range(reps):
        s = {}
        for cond, calls in out.items():
            pick = [calls[rng.randrange(len(calls))] for _ in calls]
            flat = [x for c in pick for x in c]
            s[cond] = sum(flat) / len(flat)
        diffs.append(s["vague"] - s["clear"])
    diffs.sort()
    point = (sum(x for c in out["vague"] for x in c) / sum(len(c) for c in out["vague"])
             - sum(x for c in out["clear"] for x in c) / sum(len(c) for c in out["clear"]))
    print(f"\nVague minus clear hallucination rate: {100 * point:.1f} points, cluster-bootstrap 95% CI "
          f"[{100 * diffs[int(0.025 * reps)]:.1f}, {100 * diffs[int(0.975 * reps)]:.1f}] "
          f"({len(out['vague'])} vague and {len(out['clear'])} clear calls)")


def gee(labels):
    try:
        import pandas as pd
        import statsmodels.api as sm
        import statsmodels.formula.api as smf
    except ImportError:
        print("\n(GEE skipped: pandas/statsmodels not installed)")
        return
    rows = [{"y": int(d["label"] == "HALLUCINATED"), "vague": int(d["condition"] == "vague"),
             "nova": int(d["model"] == "nova-pro"), "cwe": d["cwe"], "call": call_id(t)}
            for t, d in labels.items() if d["label"]]
    df = pd.DataFrame(rows)
    m = smf.gee("y ~ vague + nova + C(cwe)", groups="call", data=df, family=sm.families.Binomial(),
                cov_struct=sm.cov_struct.Exchangeable()).fit()
    ci = m.conf_int()
    print("\nLogistic GEE (exchangeable within call), odds ratios:")
    for name in ("vague", "nova"):
        print(f"  {name:6s} OR {math.exp(m.params[name]):.2f} [{math.exp(ci.loc[name, 0]):.2f}, "
              f"{math.exp(ci.loc[name, 1]):.2f}], p = {m.pvalues[name]:.4f}")
    # Does the clarity effect differ between the two models? (condition x model interaction)
    mi = smf.gee("y ~ vague * nova + C(cwe)", groups="call", data=df, family=sm.families.Binomial(),
                 cov_struct=sm.cov_struct.Exchangeable()).fit()
    cii = mi.conf_int()
    name = "vague:nova"
    print(f"  interaction vague x nova: ratio of ORs {math.exp(mi.params[name]):.2f} "
          f"[{math.exp(cii.loc[name, 0]):.2f}, {math.exp(cii.loc[name, 1]):.2f}], p = {mi.pvalues[name]:.4f}")


def reference_effect(labels, title):
    v = [d for d in labels.values() if d["condition"] == "vague" and d["label"] and d["vs_clear"]]
    tab = Counter((d["label"], d["vs_clear"]) for d in v)
    still = tab[("HALLUCINATED", "HALLUCINATED")]
    hall = still + tab[("HALLUCINATED", "TRACEABLE")]
    print(f"\n{title}: of {hall} vague tests hallucinated against their own requirement, "
          f"{still} ({100 * still / max(1, hall):.0f}%) are still hallucinated against the clear requirement; "
          f"full table {dict(tab)}")


def htypes(labels, title):
    c = Counter(t for d in labels.values() if d["label"] == "HALLUCINATED" for t in d["h_type"].split(";") if t)
    n = sum(1 for d in labels.values() if d["label"] == "HALLUCINATED")
    print(f"\n{title} h_type (share of {n} hallucinated tests): "
          + ", ".join(f"{k} {v} ({100 * v / max(1, n):.0f}%)" for k, v in sorted(c.items())))


def agreement(a, b, name):
    common = [t for t in a if t in b and a[t]["label"] and b[t]["label"]]
    k, po = kappa([a[t]["label"] for t in common], [b[t]["label"] for t in common])
    print(f"  {name}: n={len(common)}, agreement {100 * po:.1f}%, Cohen's kappa {k:.2f}")
    return common


def main():
    key = load_key()
    r1 = load_rater("rater1_180.filled.xlsx", key)
    r2 = load_rater("rater2_180.filled.xlsx", key)
    judge = load_judge()
    missing = [t for t, d in r1.items() if not d["label"]]
    print(f"Rater 1: {len(r1)} tests, {len(missing)} without a label")
    rates(r1, "Human (Rater 1) hallucination rate, 180 tests:")
    cluster_bootstrap(r1)
    gee(r1)
    reference_effect(r1, "Reference effect (Rater 1)")
    htypes(r1, "Rater 1")
    print("\nAgreement on the 180 tests:")
    agreement(r1, judge, "Rater 1 vs LLM judge")
    if r2:
        agreement(r1, r2, "Rater 1 vs Rater 2")
        agreement(r2, judge, "Rater 2 vs LLM judge")
        rates(r2, "Human (Rater 2) hallucination rate, 180 tests:")
        cluster_bootstrap(r2)
        gee(r2)
        reference_effect(r2, "Reference effect (Rater 2)")
        htypes(r2, "Rater 2")
        # Agreement-based label sets: 'both' = hallucinated only if both raters say so
        # (conservative); 'either' = hallucinated if at least one rater says so.
        for rule in ("both", "either"):
            comb = {}
            for t in r1:
                a, b = r1[t]["label"] == "HALLUCINATED", r2[t]["label"] == "HALLUCINATED"
                h = (a and b) if rule == "both" else (a or b)
                comb[t] = dict(r1[t], label="HALLUCINATED" if h else "TRACEABLE")
            rates(comb, f"Two raters, '{rule}' rule:")
            cluster_bootstrap(comb)
            gee(comb)
        dis = Counter((r1[t]["condition"], r1[t]["label"], r2[t]["label"]) for t in r1 if r1[t]["label"] != r2[t]["label"])
        print("\nRater disagreements by condition (condition, R1, R2):", dict(dis))
        cons = load_consensus(key)
        if cons:
            # Consensus set: the agreed label where the raters agreed, the jointly resolved label otherwise.
            comb = {}
            for t in r1:
                if r1[t]["label"] == r2[t]["label"]:
                    comb[t] = r1[t]
                else:
                    if t not in cons:
                        raise SystemExit(f"disagreement {t} has no consensus label")
                    comb[t] = dict(r1[t], label=cons[t])
            side = Counter("rater1" if cons[t] == r1[t]["label"] else "rater2" for t in cons)
            print(f"\nConsensus resolved {len(cons)} disagreements: {dict(side)}")
            rates(comb, "Two raters, consensus after discussion:")
            cluster_bootstrap(comb)
            gee(comb)
            agreement(comb, judge, "Consensus vs LLM judge")
        harm_check(key)
    else:
        print("  Rater 2: not yet available")
    rates(judge, "LLM judge hallucination rate, all 720 tests:")
    cluster_bootstrap(judge)
    gee(judge)
    reference_effect(judge, "Reference effect (LLM judge, 720)")
    htypes(judge, "LLM judge (720)")
    third_model_check()


def harm_check(key):
    """What the unsupported elements would do: both raters classified 60 tests both had labelled hallucinated."""
    files = [BLIND / f"harm_60_rater{i}.filled.xlsx" for i in (1, 2)]
    if not all(f.exists() for f in files):
        return
    cats = ("FALSE_PASS", "WRONG_FAIL", "BENIGN")
    sheets = []
    for f in files:
        ws = openpyxl.load_workbook(f)["Harm"]
        rows = list(ws.iter_rows(values_only=True))
        col = rows[0].index("FILL: harm")
        sheets.append({r[0]: (r[col] or "").strip().upper() for r in rows[1:] if r[0]})
    a, b = sheets
    ids = sorted(a)
    bad = [i for i in ids if a[i] not in cats or b.get(i) not in cats]
    if bad:
        raise SystemExit(f"harm sheets: missing or invalid values for {bad}")
    print(f"\nHarm check on {len(ids)} tests both raters labelled hallucinated:")
    for name, s in (("Rater 1", a), ("Rater 2", b)):
        print(f"  {name}: " + ", ".join(f"{c} {sum(s[i] == c for i in ids)}" for c in cats))
    k, po = kappa([a[i] for i in ids], [b[i] for i in ids])
    print(f"  category agreement {100 * po:.1f}%, kappa {k:.2f}")
    k2, po2 = kappa(["BENIGN" if a[i] == "BENIGN" else "HARM" for i in ids],
                    ["BENIGN" if b[i] == "BENIGN" else "HARM" for i in ids])
    print(f"  harmful vs benign agreement {100 * po2:.1f}%, kappa {k2:.2f}")
    both = sum(a[i] != "BENIGN" and b[i] != "BENIGN" for i in ids)
    p, lo, hi = wilson(both, len(ids))
    print(f"  harmful for both raters: {both}/{len(ids)} = {100 * p:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]")
    fp_both = sum(a[i] == b[i] == "FALSE_PASS" for i in ids)
    fp_either = sum("FALSE_PASS" in (a[i], b[i]) for i in ids)
    p, lo, hi = wilson(fp_either, len(ids))
    print(f"  FALSE_PASS: both raters {fp_both}, either rater {fp_either} = {100 * p:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]")
    print(f"  pairs (R1, R2): {dict(Counter((a[i], b[i]) for i in ids))}")
    for cond in ("vague", "clear"):
        s = [i for i in ids if key[i]["condition"] == cond]
        print(f"  {cond} ({len(s)}): R1 {dict(Counter(a[i] for i in s))}, R2 {dict(Counter(b[i] for i in s))}")


def third_model_check():
    """Judge-only replication on any generator beyond the two human-rated models."""
    allj = load_judge(models=None)
    extra = sorted({d["model"] for d in allj.values()} - set(MAIN_MODELS))
    if not extra:
        return
    try:
        import pandas as pd
        import statsmodels.api as sm
        import statsmodels.formula.api as smf
    except ImportError:
        return
    for m in extra:
        one = {t: d for t, d in allj.items() if d["model"] == m}
        rates(one, f"LLM judge, third model {m} ({len(one)} tests):")
        cluster_bootstrap(one)
        rows = [{"y": int(d["label"] == "HALLUCINATED"), "vague": int(d["condition"] == "vague"),
                 "cwe": d["cwe"], "call": call_id(t)} for t, d in one.items()]
        fit = smf.gee("y ~ vague + C(cwe)", groups="call", data=pd.DataFrame(rows),
                      family=sm.families.Binomial(), cov_struct=sm.cov_struct.Exchangeable()).fit()
        ci = fit.conf_int()
        print(f"  GEE vague OR {math.exp(fit.params['vague']):.2f} [{math.exp(ci.loc['vague', 0]):.2f}, "
              f"{math.exp(ci.loc['vague', 1]):.2f}], p = {fit.pvalues['vague']:.4g}")
        reference_effect(one, f"Reference effect (LLM judge, {m})")
        by = Counter((d["cwe"], d["condition"]) for d in one.values() if d["label"] == "HALLUCINATED")
        tot = Counter((d["cwe"], d["condition"]) for d in one.values())
        print("  per CWE (vague / clear): " + "; ".join(
            f"{c} {by[(c, 'vague')]}/{tot[(c, 'vague')]} vs {by[(c, 'clear')]}/{tot[(c, 'clear')]}"
            for c in sorted({k[0] for k in tot})))
    rows = [{"y": int(d["label"] == "HALLUCINATED"), "vague": int(d["condition"] == "vague"),
             "model": d["model"], "cwe": d["cwe"], "call": call_id(t)} for t, d in allj.items()]
    fit = smf.gee("y ~ vague + C(model) + C(cwe)", groups="call", data=pd.DataFrame(rows),
                  family=sm.families.Binomial(), cov_struct=sm.cov_struct.Exchangeable()).fit()
    ci = fit.conf_int()
    print(f"\nLLM judge, all {len(allj)} tests from {1 + len(extra) + 1} models: GEE vague OR "
          f"{math.exp(fit.params['vague']):.2f} [{math.exp(ci.loc['vague', 0]):.2f}, "
          f"{math.exp(ci.loc['vague', 1]):.2f}], p = {fit.pvalues['vague']:.4g}")


if __name__ == "__main__":
    main()
