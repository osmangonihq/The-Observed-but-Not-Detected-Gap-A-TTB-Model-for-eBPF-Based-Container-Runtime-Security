"""Exact paired statistics for the differential experiment."""
import json
from math import comb
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
diff = json.loads((ROOT / 'experiments/results/differential.json').read_text())
TOOLS = ['Falco', 'Tetragon', 'Tracee']
VARIANTS = ['stale-capability', 'post-exec-privilege', 'renamed-binary',
            'missing-parent', 'allowlisted-image', 'toctou-mismatch']
rng = np.random.default_rng(20261213)


def binom_two_sided(k, n, p=0.5):
    if n == 0:
        return 1.0
    probs = [comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(n + 1)]
    obs = probs[k]
    return min(1.0, sum(x for x in probs if x <= obs + 1e-12))


def mcnemar_exact(b, c):
    return binom_two_sided(min(b, c), b + c)


def paired_bootstrap(base, var, reps=20000):
    d = var.astype(float) - base.astype(float)
    idx = rng.integers(0, len(d), size=(reps, len(d)))
    boots = d[idx].mean(axis=1)
    return float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))


def main():
    rows = []
    for tool in TOOLS:
        fbe = diff['tools'][tool]['fired_by_event']
        ids = sorted({k[:3] for k in fbe})
        base = {tid: 1 if fbe.get(f'{tid}-baseline') else 0 for tid in ids}
        for v in VARIANTS:
            pairs = [(base[t], 1 if fbe.get(f'{t}-{v}') else 0)
                     for t in ids if f'{t}-{v}' in fbe]
            if not pairs:
                continue
            b = sum(1 for x, y in pairs if x == 1 and y == 0)
            c = sum(1 for x, y in pairs if x == 0 and y == 1)
            ba = np.array([x for x, _ in pairs])
            va = np.array([y for _, y in pairs])
            lo, hi = paired_bootstrap(ba, va)
            rows.append(dict(tool=tool, variant=v, n=len(pairs),
                             base=float(ba.mean()), var=float(va.mean()),
                             rd=float(va.mean() - ba.mean()), lo=lo, hi=hi,
                             b=int(b), c=int(c), p=mcnemar_exact(b, c)))

    order = sorted(range(len(rows)), key=lambda i: rows[i]['p'])
    prev = 0.0
    for rank, i in enumerate(order):
        adj = max(min(1.0, (len(rows) - rank) * rows[i]['p']), prev)
        prev = adj
        rows[i]['p_holm'] = adj

    out = {'schema': 'ttb-paired/1.0',
           'note': 'Paired over the fixed 25-technique corpus; exact McNemar and '
                   'paired bootstrap (20k).',
           'contrasts': rows}
    (ROOT / 'experiments/results/paired_stats.json').write_text(json.dumps(out, indent=1))
    for r in rows:
        star = '*' if r['p_holm'] < 0.05 else ''
        print(f"{r['tool']:9s} {r['variant']:20s} d={r['rd']*100:+6.1f} "
              f"p={r['p']:.4f} holm={r['p_holm']:.3f} {star}")


if __name__ == '__main__':
    main()
