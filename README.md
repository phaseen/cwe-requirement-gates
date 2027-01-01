# Replication package: CWE-specific requirement gates against security-test hallucination

Companion data and code for "CWE-Specific Requirement Gates Against Hallucination in LLM-Generated
Security Tests: A Two-Rater Study and a Multi-Objective Design-Space Analysis" (submitted to SN Computer Science).

| Path | Content |
|---|---|
| `requirements.json` | The 15 vague/clear requirement pairs (5 CWEs x 3), sent verbatim |
| `run_pilot.py` | Test generation on Amazon Bedrock (Claude Sonnet 5.5, Amazon Nova Pro), prompt included |
| `runs/<model>/` | Every raw reply, the full provider response and a per-call log (`calls.csv`): `sonnet` and `nova-pro` (human-rated) and `qwen3-235b-a22b-2507-v1` (judge-only third model) |
| `make_score_sheet.py` | Builds the test sheet `scoring/score_sheet.csv` (1,080 tests: 720 from the two main models, 360 from Qwen3) |
| `RUBRIC.md` | Traceability rubric (version 2, frozen before human rating) |
| `make_blinded_sheets.py` | Blinded rating sheets and the key |
| `scoring/blind/` | Blank sheets, both raters' labels (calibration set and 180-test sample), the raters' consensus on their 40 disagreements (`consensus_40.filled.xlsx`), both raters' harm classification of 60 hallucinated tests (`harm_60_rater*.filled.xlsx`) and the key |
| `judge_tests.py` | LLM judge (OpenAI gpt-6.2-sol on Bedrock); results and raw replies in `scoring/` |
| `scoring/judge_rubric_v1_pilot/` | First judge pass with rubric version 1 (not analysed; kept for transparency) |
| `analyze.py` | All rates, Wilson intervals, cluster bootstrap, GEE, kappas, reference effect |
| `analyze_pairs.py` | Requirement-level check of the clarity effect: bootstrap over the 15 requirement pairs and an exact sign-flip test |
| `derive_calibration.py` | Derives the optimisation calibration from the human labels |
| `optimisation/` | NSGA-II, random search, exact Pareto front, sensitivity analysis and results |
| `make_paper_figures.py` | Figures 1 to 3 of the paper |

Reproduce the analysis (Python 3.10+):

    pip install openpyxl pandas statsmodels scipy numpy matplotlib
    python analyze.py
    python analyze_pairs.py
    python derive_calibration.py
    python optimisation/src/run_experiment.py
    python make_paper_figures.py figures

Re-running `run_pilot.py` or `judge_tests.py` needs AWS credentials with Bedrock access; model
versions and outputs change over time, so a new run is a replication, not a reproduction.

The optimisation backlog in `optimisation/data/SYNTHETIC_requirement_backlog.csv` is synthetic.

Code: MIT. Data and documents: CC BY 4.0.
