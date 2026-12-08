# Results files

Machine-readable single JSON documents:
- `audit.json` — static policy audit (regenerable with `ttb_auditor`)
- `differential.json` — 175-event differential experiment
- `ablation.json` — TDS threshold and single-check ablation
- `statistics.json` — Wilson 95% confidence intervals
- `expressiveness.json` — per-cell expressiveness ratings
- `live_testbed.json` — environment record, primitive triple and measured counts
- `policy_manifest.json` — provenance of the 91 downloaded policy files

Raw logs are intentionally omitted from the public repository; the aggregated result files above are sufficient to reproduce every reported number. The small abridged evidence extract below supports Figure 6:
- `falco-live.log` — Falco alerts, three-agent run (3 events)
- `tracee-live.log` — Tracee events, three-agent run (10 events)

Abridged evidence:
- `suid-race-events-extract.jsonl` — the two captured events shown in Figure 6, transcribed field-for-field. It is labelled as an extract and is not presented as a complete log.
