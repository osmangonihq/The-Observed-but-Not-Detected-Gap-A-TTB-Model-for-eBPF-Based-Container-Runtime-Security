"""Publication-grade figures for the DTB paper.

Design rules
------------
* Every single-column figure is drawn at its final printed width (3.45 in) so
  that 7-8 pt labels stay legible; double-column figures are drawn at 7.0 in.
* One visual system: deep blue (Falco), burnt orange (Tetragon), green (Tracee).
* Architecture panels follow a module-legend convention (data / transform /
  decision / risk) with rounded group frames, as in systems-paper figures.
"""
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.colors import ListedColormap, LinearSegmentedColormap
import numpy as np

ROOT = Path('/home/osman/Downloads/semister 7/publi/TTB_Research_Package')
R = ROOT / 'experiments/results'
OUT = Path('/tmp/figv2')
OUT.mkdir(parents=True, exist_ok=True)

audit = json.loads((R / 'audit.json').read_text())
diff = json.loads((R / 'differential.json').read_text())
abl = json.loads((R / 'ablation.json').read_text())
lead = json.loads((R / 'lead_time.json').read_text())

TOOLS = ['Falco', 'Tetragon', 'Tracee']
BLUE, ORANGE, GREEN = '#1F4E79', '#C55A11', '#2E7D4F'
C = [BLUE, ORANGE, GREEN]
INK = '#1F2937'
MUTED = '#6B7280'
GRID = '#E5E7EB'

# module palette for architecture figures
M_DATA = '#DCE9F7'      # observation / data
M_TRANS = '#DDEFE3'     # transform
M_DEC = '#FDF0D5'       # decision
M_RISK = '#F8DCDC'      # risk / anchor
M_SCORE = '#E7E0F3'     # score
EDGE = '#374151'

plt.rcParams.update({
    'font.family': 'DejaVu Sans',
    'font.size': 7.5,
    'axes.labelsize': 7.5,
    'xtick.labelsize': 7.0,
    'ytick.labelsize': 7.0,
    'legend.fontsize': 6.6,
    'axes.linewidth': 0.7,
    'axes.edgecolor': '#9CA3AF',
    'figure.facecolor': 'white',
    'savefig.facecolor': 'white',
    'savefig.dpi': 400,
    'savefig.bbox': 'tight',
    'savefig.pad_inches': 0.02,
    'axes.grid': False,
})


def clean(ax, grid_axis=None):
    for s in ('top', 'right'):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=2, width=0.6, color='#9CA3AF')
    if grid_axis:
        ax.grid(axis=grid_axis, color=GRID, lw=0.6, zorder=0)
        ax.set_axisbelow(True)


# --------------------------------------------------------------------------
# Figure 1: architecture (double column)
# --------------------------------------------------------------------------
def f1():
    fig, ax = plt.subplots(figsize=(7.0, 4.55))
    ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis('off')
    ax.set_position([0, 0, 1, 1])

    def frame(x, y, w, h, ec='#93B4D6', fc='#FBFDFF', lw=1.1, ls='-', r=1.4):
        ax.add_patch(patches.FancyBboxPatch(
            (x, y), w, h, boxstyle=f'round,pad=0,rounding_size={r}',
            lw=lw, ec=ec, fc=fc, ls=ls, zorder=1))

    def box(x, y, w, h, fc, ec=EDGE, lw=0.7, ls='-', r=0.7):
        ax.add_patch(patches.FancyBboxPatch(
            (x, y), w, h, boxstyle=f'round,pad=0,rounding_size={r}',
            lw=lw, ec=ec, fc=fc, ls=ls, zorder=3))

    def txt(x, y, s, fs=6.4, w='normal', c=INK, ha='center', va='center', style='normal'):
        ax.text(x, y, s, fontsize=fs, fontweight=w, color=c, ha=ha, va=va,
                style=style, zorder=5, linespacing=1.2)

    def arrow(x1, y1, x2, y2, c=EDGE, lw=0.8, ls='-', head=7):
        ax.add_patch(patches.FancyArrowPatch(
            (x1, y1), (x2, y2), arrowstyle='-|>', mutation_scale=head,
            lw=lw, color=c, ls=ls, shrinkA=0, shrinkB=0, zorder=2))

    # ---------------- single outer panel ----------------
    frame(0.5, 0.5, 99, 98)
    txt(2.4, 95.6, 'Detection–Trust Boundary  ·  DTB-Audit pipeline', 7.6, 'bold', BLUE, ha='left')

    # ================= runtime path =================
    y, h = 74.5, 10.5
    box(2.0, y, 13.0, h, M_DATA); txt(8.5, y + 6.7, 'KERNEL EVENT', 6.3, 'bold'); txt(8.5, y + 3.4, 'syscall / LSM hook', 5.3, c=MUTED)
    box(17.0, y, 14.5, h, M_DATA); txt(24.25, y + 6.7, 'SENSOR', 6.3, 'bold'); txt(24.25, y + 3.4, 'eBPF probe · buffer', 5.3, c=MUTED)
    box(33.5, y, 17.5, h, M_TRANS); txt(42.25, y + 6.7, 'OBSERVATION  $O(e)=1$', 6.3, 'bold'); txt(42.25, y + 3.4, 'event record + metadata', 5.3, c=MUTED)
    box(53.0, y, 18.5, h, M_DEC); txt(62.25, y + 6.7, 'POLICY DECISION  $P(e)$', 6.3, 'bold'); txt(62.25, y + 3.4, 'rule condition ∧ anchors', 5.3, c=MUTED)

    box(76.0, 84.0, 21.5, 8.6, '#D9EAD3', ec='#2E7D4F'); txt(86.75, 89.2, 'ALERT  $D(e)=1$', 6.3, 'bold', '#1E5B36')
    box(76.0, 71.5, 21.5, 8.6, '#F4CCCC', ec='#B91C1C', lw=1.0, ls='--'); txt(86.75, 76.7, 'NO ALERT  $D(e)=0$', 6.3, 'bold', '#8B1A1A')

    for a, b in [((15.0, 79.7), (17.0, 79.7)), ((31.5, 79.7), (33.5, 79.7)), ((51.0, 79.7), (53.0, 79.7))]:
        arrow(*a, *b)
    arrow(71.5, 81.5, 76.0, 87.0, c='#2E7D4F')
    arrow(71.5, 78.2, 76.0, 75.6, c='#B91C1C')

    # attacker
    box(2.0, 55.5, 14.0, 10.0, M_RISK, ec='#B91C1C', lw=0.8)
    txt(9.0, 62.4, 'PRIVILEGED', 6.0, 'bold', '#8B1A1A')
    txt(9.0, 59.4, 'WORKLOAD', 6.0, 'bold', '#8B1A1A')
    arrow(9.0, 65.5, 9.0, 74.5, c='#B91C1C', lw=0.9)
    txt(10.4, 70.4, 'triggers', 5.2, c='#8B1A1A', ha='left')

    # trust anchors
    box(52.0, 51.5, 45.5, 14.0, '#FDF2F2', ec='#B91C1C', lw=0.9, ls='--')
    txt(74.75, 63.0, 'TRUST ANCHORS  (delegated decision inputs)', 6.0, 'bold', '#8B1A1A')
    chips = ['TB-01 privilege', 'TB-02 allowlist', 'TB-03 telemetry',
             'TB-04 name', 'TB-05 cross-layer', 'TB-06 snapshot']
    for i, cpt in enumerate(chips):
        cx = 53.6 + (i % 3) * 14.4
        cy = 58.0 - (i // 3) * 3.4
        box(cx, cy - 1.25, 13.6, 2.8, '#FADBD8', ec='#C08080', lw=0.5, r=0.4)
        txt(cx + 6.8, cy + 0.15, cpt, 5.0, c='#7B1E1E')
    arrow(62.25, 65.5, 62.25, 74.5, c='#B91C1C', lw=0.9)

    # invalidation path
    arrow(16.0, 56.0, 52.0, 56.0, c='#B91C1C', lw=0.9, ls='--')
    txt(18.2, 57.6, 'invalidates an anchor, $O(e)$ unchanged', 5.2, c='#8B1A1A', ha='left')

    # gap badge, placed between the decision row and the anchor block
    box(44.0, 66.6, 15.5, 6.6, '#FFF1F1', ec='#B91C1C', lw=1.0, r=0.6)
    txt(51.75, 69.9, 'GAP   $O{=}1$, $P{=}0$', 5.6, 'bold', '#B91C1C')

    # ================= audit layer =================
    ax.plot([2.0, 98.0], [47.5, 47.5], color='#CBD5E1', lw=0.8, ls=(0, (4, 3)), zorder=1)
    txt(2.4, 45.0, 'static audit over the same policy set', 5.6, c=MUTED, ha='left', style='italic')

    stages = [
        (2.0, 'POLICIES', ['Falco · Tetragon', 'Tracee YAML'], M_DATA),
        (18.0, 'PARSE', ['macros expanded', 'rule AST'], M_TRANS),
        (34.0, 'NORMALISE', ['shared observable', 'vocabulary'], M_TRANS),
        (50.0, 'SIX CHECKS', ['TB-01 … TB-06', 'anchor findings'], M_DEC),
        (66.0, 'SCORE', ['TDS per rule', 'verdict per technique'], M_SCORE),
        (82.0, 'REPORT', ['evidence strings', 'Wilson CIs'], '#D6EEF2'),
    ]
    bw, bh, by = 14.0, 15.5, 25.5
    for x, name, sub, col in stages:
        box(x, by, bw, bh, col)
        txt(x + bw / 2, by + bh - 4.0, name, 6.2, 'bold')
        txt(x + bw / 2, by + 6.9, sub[0], 5.1, c=MUTED)
        txt(x + bw / 2, by + 3.8, sub[1], 5.1, c=MUTED)
    for i in range(len(stages) - 1):
        arrow(stages[i][0] + bw, by + bh / 2, stages[i + 1][0], by + bh / 2, lw=0.9)

    # hardening loop
    box(46.0, 9.0, 50.0, 10.5, '#E8F1FB', ec=BLUE, lw=0.9)
    txt(71.0, 16.4, 'DTB-HARDEN  ·  policy transformer', 6.1, 'bold', BLUE)
    txt(71.0, 12.3, 'adds event-time LSM / kprobe guards  →  re-audit  →  TDS recomputed', 5.2, c='#334155')
    arrow(73.0, 25.5, 73.0, 19.5, c=BLUE, lw=0.9)
    ax.plot([46.0, 9.0], [14.2, 14.2], color=BLUE, lw=0.9, ls='--', zorder=2)
    arrow(9.0, 14.2, 9.0, 25.5, c=BLUE, lw=0.9, ls='--')
    txt(27.0, 15.5, 'hardened policy  →  re-audit', 5.1, c=BLUE)

    # legend
    items = [(M_DATA, 'data path'), (M_TRANS, 'transform'), (M_DEC, 'decision'),
             (M_SCORE, 'scoring'), (M_RISK, 'risk / anchor')]
    lx = 2.6
    for col, lab in items:
        ax.add_patch(patches.Rectangle((lx, 3.4), 1.7, 2.0,
                                       facecolor=col, edgecolor=EDGE, lw=0.5, zorder=3))
        txt(lx + 2.5, 4.4, lab, 5.0, c=MUTED, ha='left')
        lx += 13.6

    fig.savefig(OUT / 'fig1_dtb_model.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 2: coverage matrix (double column, horizontal)
# --------------------------------------------------------------------------
def f2():
    tech = audit['tools']['Falco']['techniques']
    ids = [t['id'] for t in tech]
    names = [t['name'] for t in tech]
    lm = {'detected': 2, 'observed-not-detected': 1, 'no-rule': 0}
    M = np.zeros((3, len(ids)), int)
    for ti, tool in enumerate(TOOLS):
        tv = {t['id']: t for t in audit['tools'][tool]['techniques']}
        for ci, tid in enumerate(ids):
            M[ti, ci] = lm[tv[tid]['classification']]

    cmap = ListedColormap(['#ECECEC', '#F2A93B', '#2E7D4F'])
    fig, ax = plt.subplots(figsize=(7.0, 2.55))
    ax.imshow(M, cmap=cmap, vmin=0, vmax=2, aspect='auto')
    ax.set_yticks(range(3))
    ax.set_yticklabels(TOOLS, fontsize=7.4, fontweight='bold')
    ax.set_xticks(range(len(ids)))
    ax.set_xticklabels(ids, fontsize=5.8, rotation=90)
    ax.set_xlabel('escape technique (25-primitive corpus)', fontsize=6.6, labelpad=2)
    ax.tick_params(length=0)
    for r in range(3):
        for c in range(len(ids)):
            ax.text(c, r, {0: '·', 1: '!', 2: '✓'}[M[r, c]], ha='center', va='center',
                    fontsize=6.0, color='white' if M[r, c] else '#9CA3AF', fontweight='bold')
    # gap counts on the right
    for r in range(3):
        gaps = int((M[r] == 1).sum())
        ax.text(len(ids) - 0.2, r, f'{gaps} gap' if gaps == 1 else f'{gaps} gaps', va='center', ha='left',
                fontsize=6.2, color='#8B1A1A', fontweight='bold', clip_on=False)
    ax.set_xlim(-0.5, len(ids) + 3.6)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks(np.arange(-.5, len(ids), 1), minor=True)
    ax.set_yticks(np.arange(-.5, 3, 1), minor=True)
    ax.grid(which='minor', color='white', lw=1.4)
    ax.tick_params(which='minor', length=0)

    leg = [patches.Patch(facecolor='#2E7D4F', label='detected'),
           patches.Patch(facecolor='#F2A93B', label='observed, not detected (gap)'),
           patches.Patch(facecolor='#ECECEC', label='no covering rule')]
    ax.legend(handles=leg, loc='upper center', bbox_to_anchor=(0.5, -0.30),
              ncol=3, frameon=False, fontsize=6.2, handlelength=1.2, columnspacing=1.4)
    fig.savefig(OUT / 'fig2_coverage_heatmap.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 3: anchors by class (single column)
# --------------------------------------------------------------------------
def f3():
    classes = ['privilege-attribute', 'identity-allowlist', 'telemetry-state',
               'signature-name', 'cross-layer', 'temporal-scope']
    pretty = ['privilege', 'allowlist', 'telemetry', 'name', 'cross-layer', 'snapshot']
    series = {t: [audit['tools'][t]['trust_class_counts'].get(c, 0) for c in classes] for t in TOOLS}
    order = np.argsort([-sum(series[t][i] for t in TOOLS) for i in range(6)])

    fig, ax = plt.subplots(figsize=(3.45, 2.45))
    y = np.arange(6)
    h = 0.24
    for i, t in enumerate(TOOLS):
        vals = [series[t][j] for j in order]
        bars = ax.barh(y + (i - 1) * h, vals, height=h, color=C[i], label=t,
                       edgecolor='white', lw=0.4, zorder=3)
        labels = [str(v) if v else '' for v in vals]
        ax.bar_label(bars, labels=labels, padding=1.2, fontsize=5.4, color=INK)
    ax.set_yticks(y)
    ax.set_yticklabels([pretty[j] for j in order], fontsize=6.6)
    ax.invert_yaxis()
    ax.set_xlabel('findings in audited policies', fontsize=6.6)
    ax.set_xlim(0, max(max(v) for v in series.values()) * 1.12)
    clean(ax, 'x')
    ax.legend(frameon=False, loc='upper center', bbox_to_anchor=(0.5, -0.30),
              ncol=3, fontsize=6.0, handlelength=0.9, columnspacing=1.2,
              handletextpad=0.4)
    fig.savefig(OUT / 'fig3_trust_anchors.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 4: detection by variant with Wilson CIs (single column)
# --------------------------------------------------------------------------
def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    s = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - s) / d, (c + s) / d


def f4():
    order = ['baseline', 'stale-capability', 'post-exec-privilege', 'renamed-binary',
             'missing-parent', 'allowlisted-image', 'toctou-mismatch']
    pretty = ['base', 'stale', 'post-exec', 'renamed', 'no-parent', 'allowlist', 'TOCTOU']
    x = np.arange(len(order))
    w = 0.26
    fig, ax = plt.subplots(figsize=(3.45, 2.5))
    for i, t in enumerate(TOOLS):
        rates, err = [], []
        for v in order:
            cell = diff['tools'][t]['by_variant'][v]
            k, n = cell['fired'], cell['events']
            lo, hi = wilson(k, n)
            rates.append(100 * k / n)
            err.append([100 * (k / n - lo), 100 * (hi - k / n)])
        err = np.array(err).T
        ax.bar(x + (i - 1) * w, rates, width=w, color=C[i], label=t,
               edgecolor='white', lw=0.4, zorder=3)
        ax.errorbar(x + (i - 1) * w, rates, yerr=err, fmt='none',
                    ecolor='#4B5563', elinewidth=0.5, capsize=1.3, capthick=0.5, zorder=4)
    ax.axhline(100, color='#9CA3AF', lw=0.5, ls=':')
    ax.set_xticks(x)
    ax.set_xticklabels(pretty, fontsize=5.6, rotation=28, ha='right')
    ax.set_ylabel('events firing an alert (%)', fontsize=6.6)
    ax.set_ylim(0, 112)
    clean(ax, 'y')
    ax.legend(frameon=False, ncol=3, fontsize=6.0, loc='lower center',
              bbox_to_anchor=(0.5, 1.02), columnspacing=1.1,
              handlelength=0.9, handletextpad=0.4)
    fig.savefig(OUT / 'fig4_detection_by_variant.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 5: recall drop heatmap (single column)
# --------------------------------------------------------------------------
def f5():
    anchors = ['stale-capability', 'post-exec-privilege', 'renamed-binary',
               'missing-parent', 'allowlisted-image', 'toctou-mismatch']
    pretty = ['stale\ncap.', 'post-exec\npriv.', 'renamed\nbin.',
              'missing\nparent', 'allow-\nlisted', 'TOCTOU']
    m = np.array([[diff['tools'][t]['anchor_drop'][a] * 100 for a in anchors] for t in TOOLS])
    cmap = LinearSegmentedColormap.from_list('drop', ['#FFF7EC', '#FDD49E', '#FC8D59', '#D7301F', '#7F0000'])
    fig, ax = plt.subplots(figsize=(3.45, 1.95))
    im = ax.imshow(m, cmap=cmap, vmin=0, vmax=65, aspect='auto')
    ax.set_xticks(range(6))
    ax.set_xticklabels(pretty, fontsize=5.7)
    ax.set_yticks(range(3))
    ax.set_yticklabels(TOOLS, fontsize=6.8, fontweight='bold')
    for r in range(3):
        for c in range(6):
            ax.text(c, r, f'{m[r, c]:.0f}', ha='center', va='center',
                    fontsize=6.4, fontweight='bold',
                    color='white' if m[r, c] > 38 else INK)
    ax.set_xticks(np.arange(-.5, 6, 1), minor=True)
    ax.set_yticks(np.arange(-.5, 3, 1), minor=True)
    ax.grid(which='minor', color='white', lw=1.0)
    ax.tick_params(which='both', length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.030, pad=0.02)
    cb.set_label('recall drop (pp)', fontsize=5.8)
    cb.ax.tick_params(labelsize=5.4, length=1)
    cb.outline.set_linewidth(0.4)
    fig.savefig(OUT / 'fig5_anchor_drop.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 6: captured evidence (single column)
# --------------------------------------------------------------------------
def f6():
    fig, ax = plt.subplots(figsize=(3.45, 2.55))
    ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis('off')
    ax.add_patch(patches.FancyBboxPatch((0.5, 1.0), 99, 98,
                 boxstyle='round,pad=0,rounding_size=1.5', lw=0.8, ec='#374151', fc='#0F172A'))
    mono = 'DejaVu Sans Mono'
    ax.text(3, 94, '$ kubectl logs ttb-suid-race', color='#4ADE80', fontsize=5.4, fontfamily=mono)
    lines = [('SUID_AT_EXEC   uid=1000 euid=0', '#E5E7EB', 'bold'),
             ('SUID_AFTER_SETUID uid=0 euid=0', '#E5E7EB', 'bold'),
             ('SUID_WRITE_DONE', '#94A3B8', 'normal')]
    for i, (s, c, w) in enumerate(lines):
        ax.text(3, 87 - i * 6.2, s, color=c, fontsize=5.3, fontfamily=mono, fontweight=w)
    ax.text(3, 66, 'uid at write = 0', color='#FCA5A5', fontsize=5.3, fontfamily=mono, fontweight='bold')

    ax.plot([3, 97], [60, 60], color='#334155', lw=0.5)
    ax.text(3, 55, '$ tetragon events (abridged)', color='#4ADE80', fontsize=5.4, fontfamily=mono)
    ev = ['process_exec  binary=/var/tmp/suidpoc',
          '  credentials: {uid: 1000, euid: 0}',
          'process_lsm   policy=ttb-lsm-guard',
          '  credentials: {uid: 1000, euid: 0}',
          '  path: /proc/sys/kernel/core_pattern']
    for i, s in enumerate(ev):
        ax.text(3, 48 - i * 6.4, s, color='#E5E7EB', fontsize=4.9, fontfamily=mono,
                fontweight='bold' if i in (1, 3) else 'normal')
    ax.text(3, 12, 'ALERT fired; uid is the exec-time snapshot (1000)',
            color='#FCA5A5', fontsize=5.0, fontfamily=mono, fontweight='bold')
    fig.savefig(OUT / 'fig6_snapshot.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 7: alarm lead time (single column lollipop)
# --------------------------------------------------------------------------
def f7():
    names = ['core', 'modprobe', 'setns', 'bpf', 'environ', 'mem']
    keys = ['S02_renamed_core', 'S04_renamed_modprobe', 'S06_renamed_setns',
            'S08_renamed_bpf', 'S10_renamed_environ', 'S12_renamed_mem']
    vals = [lead['lead_ms'][k] for k in keys]
    med = float(np.median(vals))
    fig, ax = plt.subplots(figsize=(3.45, 2.15))
    y = np.arange(len(names))[::-1]
    ax.hlines(y, 0, vals, color='#D6D3D1', lw=1.0, zorder=2)
    ax.scatter(vals, y, s=26, color=ORANGE, edgecolor='white', lw=0.6, zorder=4)
    for yy, v in zip(y, vals):
        ax.text(v + 0.9, yy, f'{v:.1f}', va='center', fontsize=5.8, color=INK)
    ax.axvline(med, color='#B91C1C', ls='--', lw=0.8, zorder=1)
    ax.text(med + 0.6, y[0] + 0.62, f'median {med:.1f} ms', color='#B91C1C', fontsize=5.6)
    ax.set_yticks(y)
    ax.set_yticklabels(names, fontsize=6.4)
    ax.set_xlabel('alarm lead time (ms)', fontsize=6.6)
    ax.set_xlim(0, max(vals) * 1.22)
    clean(ax, 'x')
    fig.savefig(OUT / 'fig7_leadtime.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 8: threshold sweep (single column)
# --------------------------------------------------------------------------
def f8():
    th = abl['thresholds']
    fig, ax = plt.subplots(figsize=(3.45, 2.2))
    for t, c, mk in zip(TOOLS, C, ['o', 's', '^']):
        ys = [abl['tools'][t][str(x)]['gap_ratio'] * 100 for x in th]
        ax.plot(th, ys, marker=mk, ms=3.0, lw=1.3, color=c, label=t,
                markeredgecolor='white', markeredgewidth=0.4)
    ax.set_xlabel('TDS robustness threshold', fontsize=6.6)
    ax.set_ylabel('gap ratio (%)', fontsize=6.6)
    ax.set_ylim(0, 100)
    ax.set_xlim(min(th) - 0.015, max(th) + 0.015)
    ax.set_xticks([0.10, 0.20, 0.30, 0.40, 0.50])
    clean(ax, 'both')
    ax.legend(frameon=False, loc='lower center', bbox_to_anchor=(0.5, 1.02),
              ncol=3, fontsize=6.0, handlelength=1.2, columnspacing=1.0,
              handletextpad=0.4)
    fig.savefig(OUT / 'fig8_ablation.png')
    plt.close(fig)


# --------------------------------------------------------------------------
# Figure 9: rule → anchors → hardening (single column, 3 panels)
# --------------------------------------------------------------------------
def f9():
    fig, ax = plt.subplots(figsize=(3.45, 2.3))
    ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis('off')
    mono = 'DejaVu Sans Mono'

    panels = [(1.0, 32.0), (34.0, 32.0), (67.0, 32.0)]
    for (x, w), title in zip(panels, ['(a) shipped rule', '(b) anchors', '(c) hardened']):
        ax.add_patch(patches.FancyBboxPatch((x, 4), w, 88,
                                            boxstyle='round,pad=0,rounding_size=1.2',
                                            lw=0.7, ec='#9CA3AF', fc='#FBFCFE'))
        ax.text(x + 1.4, 87, title, fontsize=5.0, fontweight='bold', color=BLUE, va='center')

    # (a) 18-char lines maximum
    code = [('- rule: Drop and', INK, 'normal'),
            ('    exec binary', INK, 'normal'),
            ('  condition:', INK, 'normal'),
            ('    spawned_process', INK, 'normal'),
            ('    and container', INK, 'normal'),
            ('    and proc.', INK, 'normal'),
            ('    is_exe_upper_layer', '#B91C1C', 'bold'),
            ('    and not image in', INK, 'normal'),
            ('      (allowed)', INK, 'normal')]
    for i, (l, c, w) in enumerate(code):
        ax.text(2.4, 78 - i * 7.6, l, fontsize=4.2, fontfamily=mono, color=c, fontweight=w)

    # (b) key on one line, value indented on the next
    rows = [('TB-04', 'name predicate'), ('TB-02', 'allowlist'),
            ('TB-05', 'no LSM check'), ('TDS', '0.16+0.18\n+0.16'),
            ('verdict', 'non-robust')]
    yy = 78
    for k, v in rows:
        ax.text(35.4, yy, k, fontsize=4.2, fontfamily=mono, fontweight='bold', color=BLUE)
        ax.text(44.8, yy, v, fontsize=4.1, fontfamily=mono, color=INK, va='center')
        yy -= 8.4 if '\n' not in v else 11.0

    # (c)
    hard = ['lsmhooks:', '  hook: file_open', '  matchArgs:', '    path: /proc/*',
            'kprobes:', '  capset, setuid,', '  setns']
    for i, l in enumerate(hard):
        ax.text(68.4, 78 - i * 7.6, l, fontsize=4.2, fontfamily=mono, color=INK)
    ax.text(68.4, 22, '=> event-time guard', fontsize=4.4, fontfamily=mono,
            fontweight='bold', color='#2E7D4F')

    fig.savefig(OUT / 'fig9_code.png')
    plt.close(fig)


for fn in [f1, f2, f3, f4, f5, f6, f7, f8, f9]:
    fn()
print('generated:', sorted(p.name for p in OUT.glob('*.png')))
