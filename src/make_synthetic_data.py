"""Generate the SYNTHETIC data sets used by the package (fixed seed).

1. data/SYNTHETIC_pilot_tests.csv
   60 synthetic Given-When-Then security tests whose per-cell hallucination
   counts match Table 4 of the paper. They are NOT the original model
   outputs; they exist so that pilot_stats.py can be run end to end and the
   scoring format is documented. Replace this file with the original 60
   tests (same columns) to reproduce the pilot from source.
2. data/SYNTHETIC_requirement_backlog.csv
   500 synthetic security requirements (100 per CWE) with element-presence
   flags drawn from BACKLOG_PRESENCE. Used as the workload for the
   evolutionary optimisation of the gate.
"""
import csv
import os
import random

from common import (BACKLOG_PER_CWE, BACKLOG_PRESENCE, CLEAR_SETS, CWES,
                    ELEMENTS, N_PER_CELL, PILOT_COUNTS)

SEED = 20261218
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")

TRACEABLE = {
    89: ("the login form is available",
         "the username field contains a single quote",
         "the request is rejected with HTTP 400 before any query executes"),
    79: ("a signed-in user opens the comment form",
         "the comment contains a <script> tag",
         "the request is rejected with HTTP 400"),
    639: ("user A is authenticated",
          "user A sends GET /accounts/{id} for an account owned by user B",
          "the service returns HTTP 403 with no account fields"),
    502: ("the import endpoint accepts serialized orders",
          "the payload contains a class that is not OrderDTO or LineItemDTO",
          "InvalidClassException is raised and HTTP 422 is returned"),
    327: ("a new user registers with a password",
          "the password is stored",
          "the stored value is a bcrypt hash with cost factor 12"),
}

# (H-type, unsupported element, Then-clause text) taken from the kinds of
# elements listed in Table 6 of the paper.
HALLUCINATED = {
    89: [("H1", "web application firewall", "the WAF blocks the request"),
         ("H2", "lockout duration", "the account is locked for 15 minutes"),
         ("H4", "SIEM logging", "the attempt is logged to a SIEM dashboard")],
    79: [("H1", "CAPTCHA challenge", "a CAPTCHA challenge is shown"),
         ("H4", "email alert", "an email alert is sent to the administrator"),
         ("H3", "error message text", "the page shows 'Invalid input detected'")],
    639: [("H4", "auto-ticketing", "a security ticket is opened automatically"),
          ("H1", "fraud-detection pipeline", "the fraud-detection pipeline flags user A"),
          ("H3", "redirect target", "the user is redirected to /home")],
    502: [("H1", "threat-intel feed", "the payload hash is sent to the threat-intel feed"),
          ("H2", "subclass policy", "subclasses of OrderDTO are also rejected"),
          ("H3", "error message text", "the response says 'Unsupported type'")],
    327: [("H1", "legacy-compatibility fallback", "legacy SHA-1 hashes are migrated on login"),
          ("H2", "rotation policy", "the hash is rotated every 90 days"),
          ("H2", "salt length", "the salt is 32 bytes long")],
}


def pilot_tests(rng):
    rows = []
    tid = 0
    for cwe in CWES:
        for cond in ("V", "C"):
            k = PILOT_COUNTS[cwe][cond]
            labels = [1] * k + [0] * (N_PER_CELL - k)
            rng.shuffle(labels)
            for i, h in enumerate(labels):
                tid += 1
                g, w, t = TRACEABLE[cwe]
                if h:
                    htype, elem, t = rng.choice(HALLUCINATED[cwe])
                else:
                    htype, elem = "", ""
                rows.append({
                    "test_id": f"T{tid:03d}", "synthetic": "TRUE",
                    "cwe": f"CWE-{cwe}", "condition": "vague" if cond == "V" else "clear",
                    "given": g, "when": w, "then": t,
                    "unsupported_element": elem, "h_type": htype,
                    "label": "HALLUCINATED" if h else "TRACEABLE",
                })
    return rows


def backlog(rng):
    rows = []
    rid = 0
    for cwe in CWES:
        for _ in range(BACKLOG_PER_CWE):
            rid += 1
            row = {"req_id": f"R{rid:04d}", "synthetic": "TRUE", "cwe": cwe}
            for e in ELEMENTS:
                row[e] = int(rng.random() < BACKLOG_PRESENCE[e])
            rows.append(row)
    return rows


def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    rng = random.Random(SEED)
    os.makedirs(DATA, exist_ok=True)
    write(os.path.join(DATA, "SYNTHETIC_pilot_tests.csv"), pilot_tests(rng))
    write(os.path.join(DATA, "SYNTHETIC_requirement_backlog.csv"), backlog(rng))
    with open(os.path.join(DATA, "clear_requirement_elements.csv"), "w",
              newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["cwe"] + ELEMENTS)
        for cwe in CWES:
            w.writerow([cwe] + [int(e in CLEAR_SETS[cwe]) for e in ELEMENTS])
    print("synthetic data written to", os.path.normpath(DATA))
