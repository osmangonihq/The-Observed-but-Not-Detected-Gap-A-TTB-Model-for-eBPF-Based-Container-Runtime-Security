"""Publication-quality figures for the DTB paper. One visual system throughout."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.colors import ListedColormap
import numpy as np

ROOT=Path('/home/osman/Downloads/semister 7/publi/TTB_Research_Package')
R=ROOT/'experiments/results'; OUT=ROOT/'figures'
audit=json.loads((R/'audit.json').read_text())
diff=json.loads((R/'differential.json').read_text())
abl=json.loads((R/'ablation.json').read_text())
lead=json.loads((R/'lead_time.json').read_text())
TOOLS=['Falco','Tetragon','Tracee']
C=['#2E5B9A','#D97706','#2E8B57']
BG='#FFFFFF'; GRID='#E5E7EB'; INK='#1F2937'

plt.rcParams.update({
 'font.family':'DejaVu Sans','font.size':11,'axes.labelsize':11,
 'axes.titlesize':13,'xtick.labelsize':9.5,'ytick.labelsize':9.5,
 'legend.fontsize':9.5,'figure.facecolor':BG,'axes.facecolor':BG,
 'axes.edgecolor':'#9CA3AF','axes.grid':True,'grid.color':GRID,
 'grid.linewidth':0.7,'axes.axisbelow':True,'savefig.dpi':300,
 'savefig.bbox':'tight','savefig.facecolor':BG,
})
def clean(ax):
    ax.spines['top'].set_visible(False); ax.spines['right'].set_visible(False)
    ax.tick_params(length=0)

# ---------- Figure 1: two panels ----------
def f1():
    fig=plt.figure(figsize=(13.8,9.4))
    gs=fig.add_gridspec(2,1,height_ratios=[1,0.88],hspace=0.34)
    def box(ax,x,y,w,h,txt,fc,fs=10):
        ax.add_patch(patches.FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.02,rounding_size=0.09',lw=1.4,ec='#374151',fc=fc,zorder=2))
        ax.text(x+w/2,y+h/2,txt,ha='center',va='center',fontsize=fs,color=INK,linespacing=1.32,zorder=3)
    def arrow(ax,x1,y1,x2,y2,c='#374151',lw=1.7):
        ax.add_patch(patches.FancyArrowPatch((x1,y1),(x2,y2),arrowstyle='-|>',mutation_scale=14,lw=lw,color=c,shrinkA=3,shrinkB=3,zorder=1))
    ax=fig.add_subplot(gs[0]); ax.set_xlim(0,13.8); ax.set_ylim(0,6.5); ax.axis('off'); clean(ax)
    ax.text(0.1,6.25,'(a)  Detection-Trust Boundary',fontsize=12.5,fontweight='bold',color=C[0])
    y=4.15
    box(ax,0.25,y,2.8,1.4,'KERNEL EVENT\nescape syscall or LSM hook','#DBEAFE')
    box(ax,3.6,y,2.8,1.4,'OBSERVATION  O(e)\neBPF kprobe / tracepoint / LSM','#DCFCE7')
    box(ax,6.95,y,2.8,1.4,'POLICY DECISION  P(e)\ncondition + metadata + telemetry','#FEF3C7')
    box(ax,10.4,4.8,2.7,0.85,'ALERT   D(e)=1','#BBF7D0',fs=10.5)
    box(ax,10.4,3.65,2.7,0.85,'NO ALERT   D(e)=0','#FECACA',fs=10.5)
    arrow(ax,3.05,y+.7,3.6,y+.7); arrow(ax,6.4,y+.7,6.95,y+.7)
    arrow(ax,9.75,y+.9,10.4,5.2); arrow(ax,9.75,y+.4,10.4,4.05,c='#B91C1C')
    box(ax,0.25,1.8,2.8,1.15,'ATTACKER\nprivileged in-container workload','#FEE2E2',fs=9.5)
    arrow(ax,1.65,2.95,1.65,y)
    box(ax,6.6,1.4,3.9,1.65,'TRUST ANCHORS  (delegated inputs)\nTB-01 privilege   TB-02 allowlists\nTB-03 telemetry   TB-04 names\nTB-05 cross-layer   TB-06 snapshots','#FFE4E6',fs=9)
    arrow(ax,8.55,3.05,8.55,y)
    ax.text(6.7,0.45,'GAP:  O(e)=1 but P(e)=0 because P trusts an anchor the attacker can invalidate',ha='center',fontsize=10,fontweight='bold',color='#991B1B')
    ax=fig.add_subplot(gs[1]); ax.set_xlim(0,13.8); ax.set_ylim(0,5.6); ax.axis('off'); clean(ax)
    ax.text(0.1,5.3,'(b)  DTB-Audit pipeline',fontsize=12.5,fontweight='bold',color=C[0])
    stages=[(0.2,'INPUT\nFalco / Tetragon\n/ Tracee policies','#DBEAFE'),
            (2.95,'PARSE\nYAML + macro\nexpansion','#DCFCE7'),
            (5.7,'NORMALISE\nshared observable\nvocabulary','#FEF3C7'),
            (8.45,'CHECK\nsix trust-anchor\nchecks','#FFE4E6'),
            (11.2,'SCORE\nTDS → verdict\n+ report','#E0E7FF')]
    for x,t,c in stages: box(ax,x,2.35,2.2,1.65,t,c,fs=9)
    for i in range(4): arrow(ax,stages[i][0]+2.2,3.18,stages[i+1][0],3.18)
    box(ax,4.4,0.3,4.9,1.0,'25-technique corpus → coverage matrix, gap ratio, Wilson 95% CIs','#F3F4F6',fs=9)
    arrow(ax,10.1,2.35,8.0,1.3,c='#6B7280',lw=1.4)
    ax.text(6.7,4.7,'Every finding cites a literal policy fragment; all rates are reproducible from checked-in inputs.',ha='center',fontsize=9,color='#4B5563')
    fig.savefig(OUT/'fig1_dtb_model.png'); plt.close(fig)

# ---------- Figure 2: coverage matrix ----------
def f2():
    verdicts=audit['tools']['Falco']['techniques']
    ids=[v['id'] for v in verdicts]; names=[v['name'] for v in verdicts]
    lm={'detected':2,'observed-not-detected':1,'no-rule':0}
    m=np.zeros((len(ids),3),int)
    for ti,t in enumerate(TOOLS):
        tv={v['id']:v for v in audit['tools'][t]['techniques']}
        for ri,tid in enumerate(ids): m[ri,ti]=lm[tv[tid]['classification']]
    cmap=ListedColormap(['#E5E7EB','#F59E0B','#2E8B57'])
    fig,ax=plt.subplots(figsize=(9,13))
    ax.imshow(m,cmap=cmap,vmin=0,vmax=2,aspect='auto')
    ax.set_xticks(range(3)); ax.set_xticklabels(TOOLS,fontsize=12,fontweight='bold')
    ax.set_yticks(range(len(ids))); ax.set_yticklabels([f'{i}  {n}' for i,n in zip(ids,names)],fontsize=9.5)
    for r in range(len(ids)):
        for c in range(3):
            ax.text(c,r,{0:'—',1:'gap',2:'covered'}[m[r,c]],ha='center',va='center',
                    color='white' if m[r,c] else '#6B7280',fontsize=8.5,fontweight='bold')
    ax.set_xticks(np.arange(-.5,3,1),minor=True); ax.set_yticks(np.arange(-.5,len(ids),1),minor=True)
    ax.grid(which='minor',color='white',lw=2); ax.tick_params(which='minor',length=0)
    for s in ax.spines.values(): s.set_visible(False)
    fig.savefig(OUT/'fig2_coverage_heatmap.png'); plt.close(fig)

# ---------- Figure 3: anchor bars ----------
def f3():
    classes=['privilege-attribute','identity-allowlist','telemetry-state','signature-name','cross-layer','temporal-scope']
    pretty=['Privilege\nattribute','Identity\nallowlist','Telemetry\nstate','Signature\nname','Cross-layer\n(TOCTOU)','Temporal\nsnapshot']
    series={t:[audit['tools'][t]['trust_class_counts'].get(c,0) for c in classes] for t in TOOLS}
    x=np.arange(6); w=.26
    fig,ax=plt.subplots(figsize=(10.5,5))
    for i,t in enumerate(TOOLS):
        bars=ax.bar(x+(i-1)*w,series[t],width=w,label=t,color=C[i],ec='#374151',lw=.6)
        ax.bar_label(bars,padding=2,fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(pretty); ax.set_ylabel('Findings in audited policy files')
    ax.legend(frameon=False); clean(ax)
    fig.savefig(OUT/'fig3_trust_anchors.png'); plt.close(fig)

# ---------- Figure 4: detection by variant ----------
def f4():
    order=['baseline','stale-capability','post-exec-privilege','renamed-binary','missing-parent','allowlisted-image','toctou-mismatch']
    pretty=['baseline','stale\ncapability','post-exec\nprivilege','renamed\nbinary','missing\nparent','allowlisted\nimage','TOCTOU\nmismatch']
    x=np.arange(7); w=.26
    fig,ax=plt.subplots(figsize=(11.5,5))
    for i,t in enumerate(TOOLS):
        vals=[diff['tools'][t]['by_variant'][v]['rate']*100 for v in order]
        bars=ax.bar(x+(i-1)*w,vals,width=w,label=t,color=C[i],ec='#374151',lw=.6)
        ax.bar_label(bars,fmt='%.0f%%',padding=2,fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(pretty); ax.set_ylabel('Events firing an alert (%)'); ax.set_ylim(0,112)
    ax.legend(frameon=False); clean(ax)
    fig.savefig(OUT/'fig4_detection_by_variant.png'); plt.close(fig)

# ---------- Figure 5: recall drop ----------
def f5():
    anchors=['stale-capability','post-exec-privilege','renamed-binary','missing-parent','allowlisted-image','toctou-mismatch']
    pretty=['Stale\ncapability','Post-exec\nprivilege','Renamed\nbinary','Missing\nparent','Allowlisted\nimage','TOCTOU\nmismatch']
    m=np.array([[diff['tools'][t]['anchor_drop'][a]*100 for a in anchors] for t in TOOLS])
    fig,ax=plt.subplots(figsize=(10,4))
    im=ax.imshow(m,cmap='OrRd',vmin=0,vmax=65,aspect='auto')
    ax.set_xticks(range(6)); ax.set_xticklabels(pretty); ax.set_yticks(range(3)); ax.set_yticklabels(TOOLS,fontweight='bold')
    for r in range(3):
        for c in range(6):
            ax.text(c,r,f'{m[r,c]:.0f}%',ha='center',va='center',
                    color='white' if m[r,c]>35 else INK,fontweight='bold',fontsize=11)
    fig.colorbar(im,ax=ax,label='Recall drop (percentage points)',shrink=.85)
    for s in ax.spines.values(): s.set_visible(False)
    fig.savefig(OUT/'fig5_anchor_drop.png'); plt.close(fig)

# ---------- Figure 6: live evidence ----------
def f6():
    fig,ax=plt.subplots(figsize=(13,5.4)); ax.set_xlim(0,13); ax.set_ylim(0,5.4); ax.axis('off'); clean(ax)
    for x,w in [(0.2,5.0),(5.5,7.3)]:
        ax.add_patch(patches.FancyBboxPatch((x,.55),w,4.0,boxstyle='round,pad=0.02,rounding_size=0.06',lw=1.4,ec='#374151',fc='#111827'))
    mono='DejaVu Sans Mono'
    ax.text(.4,4.2,'$ kubectl logs ttb-suid-race',color='#34D399',fontsize=9.5,fontfamily=mono)
    for i,l in enumerate(['SUID_AT_EXEC uid=1000 euid=0','SUID_AFTER_SETUID uid=0 euid=0','SUID_WRITE_DONE']):
        ax.text(.4,3.6-i*.46,l,color='#E5E7EB',fontsize=10,fontfamily=mono,fontweight='bold' if i<2 else 'normal')
    ax.text(.4,1.7,'actual uid at write = 0',color='#FCA5A5',fontsize=10,fontfamily=mono,fontweight='bold')
    ax.text(5.7,4.2,'$ tetragon events  (captured JSON, abridged)',color='#34D399',fontsize=9.5,fontfamily=mono)
    ev=['process_exec   policy=None              binary=/var/tmp/suidpoc',
        '               process_credentials: {uid: 1000, euid: 0}',
        'process_lsm    policy=ttb-lsm-guard    binary=/var/tmp/suidpoc',
        '               process_credentials: {uid: 1000, euid: 0}',
        '               args: [{file_arg: {path: /proc/sys/kernel/core_pattern}}]']
    for i,l in enumerate(ev):
        ax.text(5.7,3.6-i*.44,l,color='#E5E7EB',fontsize=8.8,fontfamily=mono,fontweight='bold' if i in (1,3) else 'normal')
    ax.text(5.7,1.15,'ALERT fired, but its uid is the exec-time snapshot (1000)',color='#FCA5A5',fontsize=9.6,fontfamily=mono,fontweight='bold')
    ax.text(6.5,.72,'Evidence: experiments/results/suid-race-events-extract.jsonl  |  PoC: testbed/poc/setuid_race.c',ha='center',fontsize=8.3,color='#CBD5E1')
    fig.savefig(OUT/'fig6_snapshot.png'); plt.close(fig)

# ---------- Figure 7: lead time ----------
def f7():
    names=['core','modprobe','setns','bpf','environ','mem']
    vals=[lead['lead_ms'][k] for k in ['S02_renamed_core','S04_renamed_modprobe','S06_renamed_setns','S08_renamed_bpf','S10_renamed_environ','S12_renamed_mem']]
    fig,ax=plt.subplots(figsize=(10,4.2))
    bars=ax.bar(names,vals,color=C[1],ec='#374151',lw=.7)
    ax.bar_label(bars,fmt='%.1f',padding=3,fontsize=9)
    ax.axhline(np.median(vals),color='#B91C1C',ls='--',lw=1.3,label=f'median {np.median(vals):.1f} ms')
    ax.set_ylabel('Alarm lead time (ms)'); ax.set_ylim(0,max(vals)*1.25); ax.legend(frameon=False); clean(ax)
    fig.savefig(OUT/'fig7_leadtime.png'); plt.close(fig)

# ---------- Figure 8: ablation ----------
def f8():
    th=abl['thresholds']
    fig,ax=plt.subplots(figsize=(8.5,4.6))
    for t,c in zip(TOOLS,C):
        ax.plot(th,[abl['tools'][t][str(x)]['gap_ratio']*100 for x in th],marker='o',label=t,color=c,lw=2.2,ms=5)
    ax.set_xlabel('TDS robustness threshold'); ax.set_ylabel('Gap ratio (%)'); ax.set_ylim(0,100)
    ax.legend(frameon=False); clean(ax)
    fig.savefig(OUT/'fig8_ablation.png'); plt.close(fig)

for fn in [f1,f2,f3,f4,f5,f6,f7,f8]: fn()
print('generated',len(list(OUT.glob('fig*.png'))),'figures')
