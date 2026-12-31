"""Shared definitions for the replication package.

Element pool, the clear-requirement element sets taken from Table 1 of the
paper, and the pilot's observed per-cell counts (Table 2).
"""
CWES = [89, 79, 639, 502, 327]
CWE_NAMES = {
    89: "SQL Injection",
    79: "Cross-Site Scripting",
    639: "Broken Access Control (IDOR)",
    502: "Insecure Deserialization",
    327: "Weak Cryptographic Storage",
}

# Gate element pool (one bit per element per CWE in the chromosome).
ELEMENTS = ["MECH", "TRIG", "STATUS", "BODY", "PARAM", "SCOPE", "CWEREF"]
ELEMENT_DESC = {
    "MECH": "named mitigation mechanism (e.g. parameterized queries, bcrypt)",
    "TRIG": "triggering condition / disallowed input set",
    "STATUS": "exact HTTP status code on violation",
    "BODY": "response body or exception type on violation",
    "PARAM": "policy parameter values (e.g. cost factor, lockout duration)",
    "SCOPE": "side-process scope (which logging/alerting/ticketing is in or out of scope)",
    "CWEREF": "explicit CWE reference",
}

# Elements stated in each clear requirement of Table 1.
CLEAR_SETS = {
    89: {"MECH", "TRIG", "STATUS", "CWEREF"},
    79: {"MECH", "TRIG", "STATUS", "CWEREF"},
    639: {"MECH", "TRIG", "STATUS", "BODY", "CWEREF"},
    502: {"MECH", "TRIG", "STATUS", "BODY", "CWEREF"},
    327: {"MECH", "PARAM", "CWEREF"},
}

# Calibration from the study's human labels (see ../../derive_calibration.py).
import json as _json
import os as _os
_CAL = _json.load(open(_os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "data",
                                     "calibration_from_study.json"), encoding="utf-8"))
LABEL_SETS = {name: ({int(k): v for k, v in d["counts"].items()}, d["n_per_cell"])
              for name, d in _CAL["label_sets"].items()}
# Primary: a test counts as hallucinated only when both human raters say so.
PILOT_COUNTS, N_PER_CELL = LABEL_SETS["both_raters"]
# Share of residual hallucination attributed to each absent element, derived
# from the H1-H4 types the raters gave to hallucinated clear-condition tests.
ABSENT_WEIGHTS = _CAL["absent_weights"]
# Values assumed in the earlier pilot, kept for the sensitivity analysis.
ASSUMED_WEIGHTS = {"MECH": 0.1, "TRIG": 0.1, "STATUS": 0.1, "BODY": 0.1,
                   "PARAM": 0.3, "SCOPE": 0.5, "CWEREF": 0.1}

# Assumed probability that a requirement in an industrial backlog already
# states each element (synthetic backlog generator).
BACKLOG_PRESENCE = {"MECH": 0.5, "TRIG": 0.4, "STATUS": 0.3, "BODY": 0.2,
                    "PARAM": 0.3, "SCOPE": 0.05, "CWEREF": 0.3}
BACKLOG_PER_CWE = 100
