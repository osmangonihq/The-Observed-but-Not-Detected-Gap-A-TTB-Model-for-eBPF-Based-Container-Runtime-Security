# Repository state (final)

This repository contains the complete research package for
"The Observed-but-Not-Detected Gap: A Detection-Trust Boundary Model for
eBPF-Based Container Runtime Security".

## Verified

- Final manuscript: `manuscript.docx` / `manuscript.pdf` (26 pages, A4, no line numbers)
- 9 figures, 17 tables, 31 references
- DOCX archive integrity verified; 12 auditor unit tests pass
- All summary result files parse as JSON; raw agent logs are NDJSON and were redacted before publication
- Figure generator (`experiments/make_figures.py`) reproduces all nine figures

## Contents

- Formal model, six-class trust-anchor taxonomy, signed polarity model and Proposition 2
- DTB-Audit static policy auditor (87 effective upstream files, 296 rules)
- 175-event differential experiment with Wilson 95% CIs
- Engine-level calibration with real Falco, Tetragon and Tracee
- Live three-agent KVM/kind testbed manifests and PoC sources
- DTB-Harden transformer with live 0/2 -> 2/2 validation
- Reviewer-style revision path, venue decision, style playbook and readiness assessment

## Limits

One kernel (6.14), cgroup v2 only, a short benign smoke test, n=3 overhead runs,
and an abridged evidence extract for Figure 6. These are stated in the manuscript.
No credentials, large VM images or machine-specific login helpers are published.
