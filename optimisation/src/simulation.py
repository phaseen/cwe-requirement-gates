"""Calibrated hallucination model and the two gate objectives.

Model (Eq. 8 of the paper): for a requirement of CWE k that states the
element set S, each generated test is hallucinated with probability

    p_k(S) = 1 - (1 - b) * prod_{j not in S} (1 - lambda_kj)

lambda_kj is calibrated so that p_k(empty) equals the vague-condition rate
and p_k(CLEAR_SETS[k]) equals the clear-condition rate of the pilot.
"""
import csv
import os
from math import exp, log

import numpy as np

from common import ABSENT_WEIGHTS, CLEAR_SETS, CWES, ELEMENTS, N_PER_CELL, PILOT_COUNTS

HERE = os.path.dirname(os.path.abspath(__file__))
BACKLOG = os.path.join(HERE, "..", "data", "SYNTHETIC_requirement_backlog.csv")


def calibrate(mode="pooled", floor=0.10, weights=None, counts=None, n=None):
    """Return lambda[k][e]. mode = 'pooled' (pooled pilot rates for every CWE)
    or 'per_cwe' (each CWE's own 6-test rates)."""
    counts = counts or PILOT_COUNTS
    n = n or N_PER_CELL
    tot_v = sum(counts[k]["V"] for k in CWES) / (n * len(CWES))
    tot_c = sum(counts[k]["C"] for k in CWES) / (n * len(CWES))
    lam = {}
    for k in CWES:
        pv, pc = (tot_v, tot_c) if mode == "pooled" else (
            counts[k]["V"] / n, counts[k]["C"] / n)
        present = CLEAR_SETS[k]
        absent = [e for e in ELEMENTS if e not in present]
        lam[k] = {}
        # elements stated in the clear requirement share the clarity effect equally
        r = (1 - pv) / (1 - pc)
        for e in present:
            lam[k][e] = 1 - r ** (1 / len(present))
        # elements missing from the clear requirement explain the residual above the floor
        resid = (1 - pc) / (1 - floor)
        W = weights or ABSENT_WEIGHTS
        wsum = sum(W[e] for e in absent)
        for e in absent:
            lam[k][e] = 1 - exp(W[e] / wsum * log(resid))
    return lam


def p_halluc(k, stated, lam, floor):
    q = 1 - floor
    for e in ELEMENTS:
        if e not in stated:
            q *= 1 - lam[k][e]
    return 1 - q


def load_backlog(path=BACKLOG):
    with open(path, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return {k: [frozenset(e for e in ELEMENTS if r[e] == "1") for r in rows if int(r["cwe"]) == k]
            for k in CWES}


class Problem:
    """Bi-objective gate design problem over a 35-bit chromosome
    (5 CWEs x 7 elements). f1 = expected share of generated tests that are
    untraceable after the gate (equals G2 review load in the full pipeline);
    f2 = expected clarification questions per requirement."""

    def __init__(self, backlog, lam, floor):
        self.backlog, self.lam, self.floor = backlog, lam, floor
        self.n_bits = len(CWES) * len(ELEMENTS)
        # Precompute per-CWE objective values for all 128 element subsets.
        self.table = {}
        for k in CWES:
            vals = np.zeros((2 ** len(ELEMENTS), 2))
            for m in range(2 ** len(ELEMENTS)):
                req = {ELEMENTS[j] for j in range(len(ELEMENTS)) if m >> j & 1}
                f1 = np.mean([p_halluc(k, s | req, lam, floor) for s in backlog[k]])
                f2 = np.mean([len(req - s) for s in backlog[k]])
                vals[m] = (f1, f2)
            self.table[k] = vals
        self.evals = 0

    def masks(self, x):
        x = np.asarray(x).reshape(len(CWES), len(ELEMENTS))
        return [int(sum(int(b) << j for j, b in enumerate(row))) for row in x]

    def evaluate(self, x):
        self.evals += 1
        ms = self.masks(x)
        v = np.mean([self.table[k][m] for k, m in zip(CWES, ms)], axis=0)
        return float(v[0]), float(v[1])

    def chromosome(self, sets):
        return np.array([int(e in sets[k]) for k in CWES for e in ELEMENTS])
