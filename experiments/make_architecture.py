"""Top-tier single-column architecture figures.

Design language: grouped 'planes' with header rules, soft shadows, numbered
stage badges, arrow labels and an explicit module legend.
"""
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.transforms import Affine2D
from pathlib import Path

OUT = Path('/tmp/figv2'); OUT.mkdir(parents=True, exist_ok=True)

INK = '#111827'; MUTED = '#6B7280'; EDGE = '#4B5563'
BLUE = '#1F4E79'; GREEN = '#2E7D4F'; RED = '#B91C1C'; AMBER = '#B45309'
PLANE_OBS = '#EEF5FC'; PLANE_DEC = '#FDF8EC'; PLANE_ANC = '#FDF2F2'
C_OBS = '#CFE2F7'; C_OBS2 = '#E3EEFB'; C_DEC = '#FBE7C6'
C_ANC = '#F7D9D9'; C_OK = '#D6EBDC'; C_BAD = '#F5D2D2'

plt.rcParams.update({'font.family': 'DejaVu Sans', 'savefig.dpi': 600,
                     'savefig.bbox': 'tight', 'savefig.pad_inches': 0.02,
                     'savefig.facecolor': 'white'})


def canvas(w, h, ymax=100):
    fig, ax = plt.subplots(figsize=(w, h))
    ax.set_xlim(0, 100); ax.set_ylim(0, ymax); ax.axis('off')
    ax.set_position([0, 0, 1, 1])
    return fig, ax


def shadow(ax, x, y, w, h, r=0.8):
    for dx, dy, a in [(0.55, -0.55, 0.06), (0.35, -0.35, 0.09), (0.18, -0.18, 0.12)]:
        ax.add_patch(patches.FancyBboxPatch(
            (x + dx, y + dy), w, h, boxstyle=f'round,pad=0,rounding_size={r}',
            lw=0, fc='#64748B', alpha=a, zorder=1))


def card(ax, x, y, w, h, fc, ec=EDGE, lw=0.65, ls='-', r=0.55, sh=True):
    if sh:
        shadow(ax, x, y, w, h, r)
    ax.add_patch(patches.FancyBboxPatch(
        (x, y), w, h, boxstyle=f'round,pad=0,rounding_size={r}',
        lw=lw, ec=ec, fc=fc, ls=ls, zorder=3))


def t(ax, x, y, s, fs=5.6, w='normal', c=INK, ha='center', va='center', st='normal', rot=0):
    ax.text(x, y, s, fontsize=fs, fontweight=w, color=c, ha=ha, va=va,
            style=st, rotation=rot, zorder=6, linespacing=1.15)


def arr(ax, x1, y1, x2, y2, c=EDGE, lw=0.7, ls='-', head=5):
    ax.add_patch(patches.FancyArrowPatch(
        (x1, y1), (x2, y2), arrowstyle='-|>', mutation_scale=head,
        lw=lw, color=c, ls=ls, shrinkA=0, shrinkB=0, zorder=4))


def plane(ax, x, y, w, h, fc, label, rule_color, right=False):
    ax.add_patch(patches.FancyBboxPatch(
        (x, y), w, h, boxstyle='round,pad=0,rounding_size=1.0',
        lw=0.5, ec='#CBD5E1', fc=fc, zorder=0))
    if right:
        t(ax, x + w - 1.8, y + h - 2.0, label, 4.6, 'bold', rule_color, ha='right')
        ax.plot([x + w - 38, x + w - 1.8], [y + h - 3.9, y + h - 3.9],
                color=rule_color, lw=0.35, alpha=0.5, zorder=1)
    else:
        t(ax, x + 1.8, y + h - 2.0, label, 4.6, 'bold', rule_color, ha='left')
        ax.plot([x + 1.8, x + w - 1.8], [y + h - 3.9, y + h - 3.9],
                color=rule_color, lw=0.35, alpha=0.5, zorder=1)


# =====================================================================
# Figure 1: DTB model with planes
# =====================================================================
fig, ax = canvas(3.45, 3.35)
ax.add_patch(patches.FancyBboxPatch((0.5, 0.5), 99, 99,
             boxstyle='round,pad=0,rounding_size=1.4', lw=0.8,
             ec='#94A3B8', fc='white', zorder=0))

# planes
plane(ax, 11.0, 70.0, 87.0, 27.0, PLANE_OBS, 'OBSERVATION PLANE', BLUE)
plane(ax, 11.0, 39.0, 87.0, 27.0, PLANE_DEC, 'DECISION PLANE', AMBER)
plane(ax, 11.0, 10.0, 87.0, 25.0, PLANE_ANC, 'DELEGATED INPUTS', RED, right=True)

# observation cards
for x, title, sub in [(13.0, 'KERNEL EVENT', 'syscall / LSM'),
                      (41.0, 'SENSOR', 'eBPF probe'),
                      (69.0, 'OBSERVATION', r'$O(e)=1$')]:
    card(ax, x, 75.0, 26.0, 13.0, C_OBS if x < 60 else C_OBS2)
    t(ax, x + 13.0, 83.6, title, 5.2, 'bold')
    t(ax, x + 13.0, 79.0, sub, 4.5, c=MUTED)
for x in (39.0, 67.0):
    arr(ax, x, 81.5, x + 2.0, 81.5)

# decision card + outcomes
card(ax, 13.0, 46.0, 34.0, 15.0, C_DEC)
t(ax, 30.0, 56.4, 'POLICY DECISION', 5.2, 'bold')
t(ax, 30.0, 52.2, r'$P(e)$  ·  rule ∧ anchors', 4.8, c=MUTED)
card(ax, 50.0, 53.0, 46.0, 8.6, C_OK, ec=GREEN)
t(ax, 73.0, 57.3, r'ALERT   $D(e)=1$', 5.2, 'bold', '#1E5B36')
card(ax, 50.0, 43.4, 46.0, 8.6, C_BAD, ec=RED, ls='--')
t(ax, 73.0, 47.7, r'NO ALERT   $D(e)=0$', 5.2, 'bold', '#8B1A1A')
arr(ax, 47.0, 56.8, 50.0, 56.8, c=GREEN)
arr(ax, 47.0, 50.0, 50.0, 47.7, c=RED)

# anchors
chips = [('TB-01', 'privilege'), ('TB-02', 'allowlist'), ('TB-03', 'telemetry'),
         ('TB-04', 'name'), ('TB-05', 'cross-layer'), ('TB-06', 'snapshot')]
for i, (tid, name) in enumerate(chips):
    cx = 13.5 + (i % 3) * 28.6
    cy = 27.0 - (i // 3) * 8.4
    card(ax, cx, cy - 3.2, 27.0, 7.4, C_ANC, ec='#C08080', lw=0.45, r=0.4, sh=False)
    t(ax, cx + 13.5, cy + 0.9, tid, 4.6, 'bold', '#7B1E1E')
    t(ax, cx + 13.5, cy - 1.6, name, 4.6, c='#7B1E1E')

# anchor feed through the gap between the two outcome cards
arr(ax, 30.0, 35.0, 30.0, 46.0, c=RED, lw=0.9)

# gap badge
card(ax, 58.0, 39.2, 36.0, 3.6, '#FFF5F5', ec=RED, lw=0.7, r=0.3, sh=False)
t(ax, 76.0, 41.0, r'GAP   $O{=}1$, $P{=}0$', 4.2, 'bold', RED)

# attacker rail
card(ax, 2.2, 30.0, 6.6, 40.0, '#FBE3E3', ec=RED, lw=0.7, r=0.8)
t(ax, 5.5, 50.0, 'PRIVILEGED  WORKLOAD', 4.4, 'bold', '#8B1A1A', rot=90)
ax.plot([8.8, 10.8], [68.0, 68.0], color=RED, lw=0.7, zorder=4)
ax.plot([10.8, 10.8], [81.5, 68.0], color=RED, lw=0.7, zorder=4)
arr(ax, 10.8, 81.5, 13.0, 81.5, c=RED, lw=0.7)
ax.plot([8.8, 11.6], [32.0, 32.0], color=RED, lw=0.7, ls='--', zorder=4)
arr(ax, 11.6, 32.0, 13.5, 32.0, c=RED, lw=0.7, ls='--')

# legend
items = [(C_OBS, 'observed'), (C_DEC, 'decision'), (C_ANC, 'anchor'), (C_OK, 'alert'), (C_BAD, 'gap')]
x = 12.5
for col, lab in items:
    ax.add_patch(patches.Rectangle((x, 2.6), 2.0, 2.6, facecolor=col,
                                   edgecolor=EDGE, lw=0.35, zorder=3))
    t(ax, x + 2.9, 3.9, lab, 4.0, c=MUTED, ha='left')
    x += 17.2

fig.savefig(OUT / 'fig1a_dtb_model.png'); plt.close(fig)


# =====================================================================
# Figure 2: DTB-Audit pipeline with stage badges and artifacts
# =====================================================================
fig, ax = canvas(3.45, 3.55)
ax.add_patch(patches.FancyBboxPatch((0.5, 0.5), 99, 99,
             boxstyle='round,pad=0,rounding_size=1.4', lw=0.8,
             ec='#94A3B8', fc='white', zorder=0))

stages = [
    ('1', 'POLICIES', 'Falco · Tetragon · Tracee', 'YAML', C_OBS),
    ('2', 'PARSE', 'macro expansion', 'rule AST', '#DDEFE3'),
    ('3', 'NORMALISE', 'shared vocabulary', 'observables', '#DDEFE3'),
    ('4', 'SIX CHECKS', 'TB-01 … TB-06', 'findings', C_DEC),
    ('5', 'SCORE', 'TDS · verdict', 'scores', '#E7E0F3'),
    ('6', 'REPORT', 'evidence · CIs', 'JSON + MD', '#D6EEF2'),
]
x0, w, h = 16.0, 66.0, 9.6
ys = [84.5, 72.0, 59.5, 47.0, 34.5, 22.0]
for (num, name, sub, art, col), y in zip(stages, ys):
    card(ax, x0, y, w, h, col)
    # stage badge
    ax.add_patch(patches.Circle((x0 + 4.2, y + h / 2), 2.6, facecolor='white',
                                edgecolor=EDGE, lw=0.6, zorder=5))
    t(ax, x0 + 4.2, y + h / 2, num, 4.4, 'bold')
    t(ax, x0 + 8.6, y + 6.3, name, 5.6, 'bold', ha='left')
    t(ax, x0 + 8.6, y + 2.8, sub, 4.4, c=MUTED, ha='left')
    # artifact tag
    ax.add_patch(patches.FancyBboxPatch((x0 + w - 20.0, y + 2.3), 18.4, 5.0,
                 boxstyle='round,pad=0,rounding_size=0.6', lw=0.35,
                 ec='#94A3B8', fc='white', alpha=0.75, zorder=4))
    t(ax, x0 + w - 10.8, y + 4.8, art, 4.0, c='#334155')

for i in range(len(stages) - 1):
    arr(ax, x0 + w / 2, ys[i], x0 + w / 2, ys[i + 1] + h, lw=0.7)

# subgroup brackets
def bracket(y_top, y_bot, label, color):
    xb = 13.2
    ax.plot([xb, xb], [y_bot, y_top], color=color, lw=0.7, zorder=2)
    ax.plot([xb, xb + 1.4], [y_top, y_top], color=color, lw=0.7, zorder=2)
    ax.plot([xb, xb + 1.4], [y_bot, y_bot], color=color, lw=0.7, zorder=2)
    t(ax, 11.6, (y_top + y_bot) / 2, label, 4.0, 'bold', color, rot=90)

bracket(84.5 + h, 59.5, 'ingest', BLUE)
bracket(47.0 + h, 34.5, 'audit', AMBER)
bracket(22.0 + h, 22.0, 'emit', GREEN)

# harden loop
card(ax, 16.0, 5.0, 66.0, 10.0, '#E8F1FB', ec=BLUE, lw=0.7, r=0.6)
t(ax, 49.0, 11.2, 'DTB-HARDEN', 5.2, 'bold', BLUE)
t(ax, 49.0, 7.6, 'adds event-time guards → re-audit', 4.4, c='#334155')
ax.plot([82.0, 95.0], [22.0, 22.0], color=BLUE, lw=0.7, zorder=2)
ax.plot([95.0, 95.0], [10.0, 22.0], color=BLUE, lw=0.7, zorder=2)
arr(ax, 95.0, 10.0, 82.0, 10.0, c=BLUE, lw=0.7)
ax.plot([16.0, 8.6], [10.0, 10.0], color=BLUE, lw=0.7, ls='--', zorder=2)
ax.plot([8.6, 8.6], [10.0, 88.0], color=BLUE, lw=0.7, ls='--', zorder=2)
arr(ax, 8.6, 88.0, 16.0, 88.0, c=BLUE, lw=0.7, ls='--')

fig.savefig(OUT / 'fig1b_dtb_audit.png'); plt.close(fig)
print('premium figures written')
