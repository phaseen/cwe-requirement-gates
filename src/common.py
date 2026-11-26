"""Shared definitions for the replication package.

Element pool, the clear-requirement element sets taken from Table 2 of the
paper, and the pilot's observed per-cell counts (Table 4).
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

# Elements stated in each clear requirement of Table 2.
CLEAR_SETS = {
    89: {"MECH", "TRIG", "STATUS", "CWEREF"},
    79: {"MECH", "TRIG", "STATUS", "CWEREF"},
    639: {"MECH", "TRIG", "STATUS", "BODY", "CWEREF"},
    502: {"MECH", "TRIG", "STATUS", "BODY", "CWEREF"},
    327: {"MECH", "PARAM", "CWEREF"},
}

# Observed pilot counts: hallucinated tests out of 6 per cell (Table 4).
PILOT_COUNTS = {
    89: {"V": 4, "C": 2},
    79: {"V": 3, "C": 2},
    639: {"V": 4, "C": 2},
    502: {"V": 3, "C": 3},
    327: {"V": 3, "C": 2},
}
N_PER_CELL = 6

# Assumed share of the residual (clear-condition) hallucination attributable to
# each element when it is absent. Derived from the H1-H4 types in Table 6:
# most unstated elements were out-of-scope components and side processes
# (SCOPE) or policy values (PARAM). These are modelling assumptions.
ABSENT_WEIGHTS = {"MECH": 0.1, "TRIG": 0.1, "STATUS": 0.1, "BODY": 0.1,
                  "PARAM": 0.3, "SCOPE": 0.5, "CWEREF": 0.1}

# Assumed probability that a requirement in an industrial backlog already
# states each element (synthetic backlog generator).
BACKLOG_PRESENCE = {"MECH": 0.5, "TRIG": 0.4, "STATUS": 0.3, "BODY": 0.2,
                    "PARAM": 0.3, "SCOPE": 0.05, "CWEREF": 0.3}
BACKLOG_PER_CWE = 100
