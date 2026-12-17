# The Observed-but-Not-Detected Gap

**A Detection-Trust Boundary Model for eBPF-Based Container Runtime Security**

This repository contains the manuscript and the artefacts needed to reproduce its results:

- `manuscript.pdf` — the paper.
- `figures/` — all ten figures, generated from checked-in data.
- `auditor/` — DTB-Audit: parsers, trust-anchor checks, scoring, hardening transformer, and twelve unit tests.
- `experiments/` — the frozen policy corpus, the differential harness, the statistical analysis, and aggregated results.
- `testbed/` — Kubernetes manifests, Tetragon/Falco/Tracee policies, and the setuid proof of concept used in the live study.
- `vm/` — notes for rebuilding the single-node testbed (no disk images).

The manuscript source (LaTeX) and the Word file are intentionally not published; the PDF is the reference version.

## Headline results

Coverage was adjudicated by hand for every rule-technique candidate pair, then checked by a second annotator over all 298 unique candidate pairs (Cohen's κ = 0.70, observed agreement 0.94).

| Tool | Covered techniques | Observed-but-not-detected | Gap ratio |
|---|---|---|---|
| Falco | 14 | 12 | 85.7% |
| Tetragon | 6 | 0 | 0% |
| Tracee | 8 | 0 | 0% |

Plain observable-class matching, by contrast, reports 13/23, 3/13 and 1/19. The matching rule changes the conclusion: the gap is concentrated in Falco's shipped ruleset.

On the 175-event differential experiment, exact paired tests with Holm correction leave one contrast significant: Falco under a TOCTOU mismatch (−56 points, 95% CI [−76, −36], p = 0.0001).

## Reproduce

```bash
# static audit (writes experiments/results/audit.json and a Markdown report)
cd auditor
python3 -m ttb_auditor.cli ../experiments/policies \
  --json ../experiments/results/audit.json \
  --markdown ../experiments/results/audit.md

# unit tests
python3 -m unittest discover -s tests

# figures
python3 ../experiments/make_figures.py
python3 ../experiments/make_architecture.py

# statistics and adjudicated mapping
python3 ../experiments/paired_stats.py
python3 ../experiments/curated_mapping.py
```

Python 3.10+ with PyYAML and Matplotlib. No network access is required at audit time.

## What is where

| Path | Contents |
|---|---|
| `experiments/results/audit.json` | per-rule findings and per-technique verdicts |
| `experiments/results/curated_mapping.json` | adjudicated coverage, the gold standard |
| `experiments/results/interrater.json` | second-annotator agreement (κ = 0.70, n = 298) |
| `experiments/results/paired_stats.json` | exact McNemar and paired bootstrap, Holm-corrected |
| `experiments/results/differential_pre_polarity.json` | differential run before the polarity-aware interpreter |
| `experiments/results/differential.json` | per-event rule firings across seven variants |
| `experiments/results/live_testbed.json` | live primitive outcomes and agent configuration |
| `experiments/results/engine_differential.json` | engine-level calibration |

Raw agent logs are abridged where they were large. The full trace of the setuid run was lost when the testbed disk was reclaimed; the abridged extract says which events it preserves.

## Ethics

All primitives are publicly documented. No novel kernel exploit is included; the setuid helper is a capability demonstration against a privileged pod. No credentials or personal data are present in the artefacts.

## Live rerun (write-specific guard)

The baseline openat miss was traced to a syscall-hook mismatch (the probe's busybox shell calls `open`, not `openat`). A write-specific Tetragon LSM `file_permission` guard with `mask == MAY_WRITE` fired on the four attack/restore writes and none of the reads, on kernel 6.14.0 and again on kernel 6.19.10. A three-agent run on 6.19.10 reproduced the qualitative comparison, and the cgroup v1 release_agent write was exercised once and caught by the same write-specific guard. See `experiments/results/live_rerun_kernel614.json` and `live_rerun_kernel619.json`.

## DTB-Harden synthesizer

`auditor/ttb_auditor/synthesize.py` emits a typed Tetragon guard for each of the 12 curated gap techniques (3 write-specific `file_permission` LSM guards, 2 object-specific `file_open` guards, 7 syscall kprobes); all 12 pass the offline schema checker (`experiments/results/synthesis.json`) and the generated policies are in `testbed/policies/synth/`.

## 25-technique engine campaign

A privileged probe exercised the corpus against all three stock agents on kernel 6.14.0 (`experiments/results/live_engine25.json`): Tetragon emitted technique-attributable policy events for 6 techniques, Falco alerted on 5 (3 technique-specific), Tracee on none. A 120 s benign workload under the write-specific guard produced 0 guard events over 1,138 guarded reads (`experiments/results/live_benign_workload.json`).
