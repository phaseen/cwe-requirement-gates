"""Make blinded scoring sheets for the human raters.

The test_id in scoring/score_sheet.csv names the model and condition, so raters
score from a sheet keyed by an opaque blind_id instead. Outputs (never overwrites):

  scoring/blind/rater1_all.csv          all 720 tests, shuffled (Rater 1)
  scoring/blind/calibration_20.csv      20 tests, 1 per model x condition x CWE cell;
                                        both raters score these first, then discuss.
                                        Excluded from the agreement statistics.
  scoring/blind/rater2_180.csv          180 tests, 9 per cell, disjoint from the
                                        calibration rows (Rater 2)
  scoring/blind/KEY_do_not_open.csv     blind_id -> test_id, model, condition, ...

The clear_requirement column is filled only on vague rows, so the condition
cannot be hidden; the model and repetition are hidden.
"""
import csv
import pathlib
import random
import sys
from collections import defaultdict

HERE = pathlib.Path(__file__).resolve().parent
SHEET = HERE / "scoring" / "score_sheet.csv"
OUT = HERE / "scoring" / "blind"
SEED = 2027
CALIB_PER_CELL = 1
RATER2_PER_CELL = 9
SCORE_COLS = ["label", "unsupported_element", "h_type", "label_vs_clear"]
SHOWN_COLS = ["blind_id", "requirement", "clear_requirement", "given", "when", "then"]
KEY_COLS = ["blind_id", "test_id", "model", "rep", "cwe", "condition", "pair"]


def write(path, rows, cols):
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in cols})


def main():
    if OUT.exists() and any(OUT.iterdir()):
        sys.exit(f"{OUT} already has files; move them away first so no scores are overwritten.")
    OUT.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    rows = list(csv.DictReader(SHEET.open(encoding="utf-8")))
    rng.shuffle(rows)
    for i, r in enumerate(rows, 1):
        r["blind_id"] = f"B{i:03d}"

    cells = defaultdict(list)
    for r in rows:
        cells[(r["model"], r["condition"], r["cwe"])].append(r)
    calib, rater2 = [], []
    for key in sorted(cells):
        pool = cells[key][:]
        rng.shuffle(pool)
        need = CALIB_PER_CELL + RATER2_PER_CELL
        if len(pool) < need:
            sys.exit(f"cell {key} has {len(pool)} rows, needs {need}")
        calib += pool[:CALIB_PER_CELL]
        rater2 += pool[CALIB_PER_CELL:need]
    rng.shuffle(calib)
    rng.shuffle(rater2)

    cols = SHOWN_COLS + SCORE_COLS
    write(OUT / "rater1_all.csv", rows, cols)
    write(OUT / "calibration_20.csv", calib, cols)
    write(OUT / "rater2_180.csv", rater2, cols)
    for r in rows:
        r["set"] = ("calibration" if r in calib else "rater2" if r in rater2 else "rater1_only")
    write(OUT / "KEY_do_not_open.csv", rows, KEY_COLS + ["set"])
    print(f"{len(rows)} rater1, {len(calib)} calibration, {len(rater2)} rater2 -> {OUT}")


if __name__ == "__main__":
    main()
