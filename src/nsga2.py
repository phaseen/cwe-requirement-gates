"""Minimal NSGA-II for binary chromosomes (Deb et al., 2002).

Uniform crossover, bit-flip mutation, binary tournament on
(rank, crowding distance), elitist (mu + lambda) survival.
"""
import numpy as np


def dominates(a, b):
    return all(x <= y for x, y in zip(a, b)) and any(x < y for x, y in zip(a, b))


def fast_nondominated_sort(F):
    n = len(F)
    S = [[] for _ in range(n)]
    cnt = np.zeros(n, dtype=int)
    fronts = [[]]
    for p in range(n):
        for q in range(n):
            if p == q:
                continue
            if dominates(F[p], F[q]):
                S[p].append(q)
            elif dominates(F[q], F[p]):
                cnt[p] += 1
        if cnt[p] == 0:
            fronts[0].append(p)
    i = 0
    while fronts[i]:
        nxt = []
        for p in fronts[i]:
            for q in S[p]:
                cnt[q] -= 1
                if cnt[q] == 0:
                    nxt.append(q)
        i += 1
        fronts.append(nxt)
    return fronts[:-1]


def crowding(F, idx):
    d = {i: 0.0 for i in idx}
    if len(idx) <= 2:
        return {i: float("inf") for i in idx}
    F = np.asarray(F)
    for m in range(F.shape[1]):
        s = sorted(idx, key=lambda i: F[i, m])
        d[s[0]] = d[s[-1]] = float("inf")
        rng = F[s[-1], m] - F[s[0], m] or 1.0
        for a in range(1, len(s) - 1):
            d[s[a]] += (F[s[a + 1], m] - F[s[a - 1], m]) / rng
    return d


def run(problem, pop_size=100, generations=100, p_cx=0.9, seed=0):
    rng = np.random.default_rng(seed)
    L = problem.n_bits
    pm = 1.0 / L
    P = rng.integers(0, 2, size=(pop_size, L))
    FP = [problem.evaluate(x) for x in P]

    def rank_crowd(F):
        fr = fast_nondominated_sort(F)
        rank, cd = np.zeros(len(F), dtype=int), np.zeros(len(F))
        for r, f in enumerate(fr):
            c = crowding(F, f)
            for i in f:
                rank[i], cd[i] = r, c[i]
        return rank, cd, fr

    rank, cd, _ = rank_crowd(FP)
    for _ in range(generations):
        def tour():
            a, b = rng.integers(0, pop_size, 2)
            if rank[a] != rank[b]:
                return a if rank[a] < rank[b] else b
            return a if cd[a] >= cd[b] else b
        Q = []
        while len(Q) < pop_size:
            p1, p2 = P[tour()], P[tour()]
            if rng.random() < p_cx:
                m = rng.integers(0, 2, L).astype(bool)
                c1, c2 = np.where(m, p1, p2), np.where(m, p2, p1)
            else:
                c1, c2 = p1.copy(), p2.copy()
            for c in (c1, c2):
                flip = rng.random(L) < pm
                c[flip] = 1 - c[flip]
                Q.append(c)
        Q = np.array(Q[:pop_size])
        FQ = [problem.evaluate(x) for x in Q]
        R, FR = np.vstack([P, Q]), FP + FQ
        rk, c, fr = rank_crowd(FR)
        sel = []
        for f in fr:
            if len(sel) + len(f) <= pop_size:
                sel += f
            else:
                sel += sorted(f, key=lambda i: -c[i])[: pop_size - len(sel)]
                break
        P, FP = R[sel], [FR[i] for i in sel]
        rank, cd, _ = rank_crowd(FP)
    first = fast_nondominated_sort(FP)[0]
    return P[first], [FP[i] for i in first]
