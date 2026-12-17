"""Curated gold-standard mapping for the DTB coverage study.

A rule covers a technique only when its predicate fires on the technique's
specific object or operation. Generic exec/mount/file rules do not count.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'auditor'))
from ttb_auditor.engine import audit_directory

res = audit_directory(ROOT / 'experiments/policies')

CURATED = {
    'Falco': {
        'T01': ['Detect release_agent'],
        'T04': ['Debugfs Launched'],
        'T05': ['Change thread namespace'],
        'T09': ['Non sudo setuid'],
        'T11': ['Linux Kernel Module Injection'],
        'T12': ['BPF Program Not Profiled'],
        'T13': ['PTRACE'],
        'T14': ['Fileless execution via memfd'],
        'T15': ['Mount Launched in Privileged', 'Launch Sensitive Mount'],
        'T17': ['Privileged Container Device Access'],
        'T18': ['Adding ssh keys to authorized_keys'],
        'T20': ['Schedule Cron Jobs'],
        'T22': ['Unprivileged Delegation of Page Faults'],
        'T24': ['Read environment variable from /proc'],
    },
    'Tetragon': {
        'T06': ['sys_pivot_root'],
        'T09': ['commit_creds', 'sys_setuid', 'sys_setresuid', 'sys_setreuid'],
        'T11': ['do_init_module'],
        'T12': ['bpf_check'],
        'T13': ['sys_ptrace'],
        'T15': ['sys_mount'],
    },
    'Tracee': {
        'T01': ['cgroup_release_agent'],
        'T02': ['core_pattern_modification'],
        'T07': ['docker_abuse'],
        'T09': ['setuid'],
        'T11': ['kernel_module_loading'],
        'T13': ['ptrace_code_injection', 'process_vm_write_inject'],
        'T14': ['fileless_execution'],
        'T15': ['disk_mount'],
    },
}


def main():
    out = {'schema': 'ttb-mapping/1.0',
           'method': 'manual adjudication of every observable-class candidate pair',
           'tools': {}}
    for tool in ['Falco', 'Tetragon', 'Tracee']:
        rules = res[tool].rule_audits
        rows = []
        for tid, pats in CURATED[tool].items():
            chosen = [ra for ra in rules
                      if any(p.lower() in ra.rule.name.lower() for p in pats)]
            rows.append({'id': tid, 'rules': [ra.rule.name for ra in chosen],
                         'robust': any(ra.robust for ra in chosen)})
        det = sum(1 for r in rows if r['robust'])
        gap = len(rows) - det
        entry = {'covered': len(rows), 'detected': det, 'gap': gap,
                 'gap_ratio': round(gap / len(rows), 4) if rows else 0.0,
                 'techniques': rows}
        cur = {(r['id'], n) for r in rows for n in r['rules']}
        direct = {(v.technique.id, ra.rule.name)
                  for v in res[tool].verdicts for ra in v.direct_rules}
        cand = {(v.technique.id, ra.rule.name)
                for v in res[tool].verdicts for ra in v.covering_rules}
        for name, s in (('direct', direct), ('class', cand)):
            tp = len(s & cur)
            entry[f'{name}_precision'] = round(tp / len(s), 3) if s else 0.0
            entry[f'{name}_recall'] = round(tp / len(cur), 3) if cur else 0.0
        out['tools'][tool] = entry

    dest = ROOT / 'experiments/results/curated_mapping.json'
    dest.write_text(json.dumps(out, indent=1))
    for t, v in out['tools'].items():
        print(f"{t:9s} covered={v['covered']:2d} gap={v['gap']:2d} "
              f"ratio={v['gap_ratio']*100:5.1f}% | direct P={v['direct_precision']:.2f} "
              f"R={v['direct_recall']:.2f} | class P={v['class_precision']:.2f} "
              f"R={v['class_recall']:.2f}")


if __name__ == '__main__':
    main()
