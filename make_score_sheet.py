#!/usr/bin/env python3
"""Turn the saved replies into one scoring sheet (one row per generated test).

    python3 make_score_sheet.py            # writes scoring/score_sheet.csv

Each row shows the requirement the test must be traced to. Rows are shuffled
(fixed seed) so neighbouring tests do not influence each other. The rater fills:
  label            TRACEABLE or HALLUCINATED (rubric in RUBRIC.md)
  unsupported_element  the unstated element(s), if HALLUCINATED
  h_type           H1 component, H2 policy value, H3 response detail, H4 side process
  label_vs_clear   VAGUE tests only: the label when the same test is judged
                   against the CLEAR requirement of its CWE (reference effect)
"""

import csv
import json
import pathlib
import random

from run_pilot import parse_tests

HERE = pathlib.Path(__file__).resolve().parent


def main():
    reqs = {r["id"]: r for r in json.loads((HERE / "requirements.json").read_text())["requirements"]}
    clear_of = {(r["cwe"], r["pair"]): r["text"] for r in reqs.values() if r["condition"] == "clear"}
    rows = []
    for model_dir in sorted((HERE / "runs").iterdir()):
        for f in sorted((model_dir / "raw").glob("*.txt")):
            req_id, rep = f.stem.split("__rep")
            r = reqs[req_id]
            for i, t in enumerate(parse_tests(f.read_text()), 1):
                rows.append({
                    "test_id": f"{model_dir.name}-{req_id}-r{rep}-t{i}",
                    "synthetic": "FALSE", "model": model_dir.name, "rep": rep,
                    "cwe": r["cwe"], "condition": r["condition"],
                    "requirement": r["text"],
                    "pair": r["pair"],
                    "clear_requirement": clear_of[(r["cwe"], r["pair"])] if r["condition"] == "vague" else "",
                    "given": t["given"], "when": t["when"], "then": t["then"],
                    "label": "", "unsupported_element": "", "h_type": "", "label_vs_clear": "",
                })
    random.Random(2027).shuffle(rows)
    out = HERE / "scoring"
    out.mkdir(exist_ok=True)
    with (out / "score_sheet.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} tests -> {out / 'score_sheet.csv'}")


if __name__ == "__main__":
    main()
