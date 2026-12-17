"""Inter-rater agreement between the curated mapping and the blind annotator."""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
key = {d['pair']: d['label'] for d in json.loads((ROOT / 'analysis/full_coding_key.json').read_text())}
labels = json.loads((ROOT / 'analysis/labels_full.json').read_text())

pairs = sorted(p for p in key if p in labels)
a = [1 if key[p] else 0 for p in pairs]
b = [1 if labels[p] == 'cover' else 0 for p in pairs]
n = len(pairs)

tp = sum(1 for x, y in zip(a, b) if x and y)
tn = sum(1 for x, y in zip(a, b) if not x and not y)
po = (tp + tn) / n
pa, pb = sum(a) / n, sum(b) / n
pe = pa * pb + (1 - pa) * (1 - pb)
kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0

dis = [p for p, x, y in zip(pairs, a, b) if x != y]
out = {'schema': 'ttb-interrater/1.0', 'n': n,
       'observed_agreement': round(po, 3), 'kappa': round(kappa, 3),
       'positives_curated': int(sum(a)), 'positives_rater': int(sum(b)),
       'tp': tp, 'tn': tn, 'disagreement_count': len(dis),
       'disagreements': dis,
       'note': 'second annotator blind to the curated mapping over all unique '
               'observable-class candidate pairs'}
(ROOT / 'experiments/results/interrater.json').write_text(json.dumps(out, indent=1))
print(out)
