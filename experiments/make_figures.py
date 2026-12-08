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
BLUE='#2E5B9A'; RED='#B91C1C'; MONO='DejaVu Sans Mono'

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
    fig=plt.figure(figsize=(6.9,4.7),facecolor='white'); fig.patch.set_edgecolor('none')
    gs=fig.add_gridspec(2,1,height_ratios=[1,0.93],hspace=0.20)
    fig.subplots_adjust(left=0.01,right=0.99,top=0.98,bottom=0.02)

    def box(ax,x,y,w,h,lines,fc,fs=6.4):
        ax.add_patch(patches.FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.008,rounding_size=0.025',
                     lw=0.9,ec='#374151',fc=fc,zorder=2))
        ax.text(x+w/2,y+h/2,'\n'.join(lines),ha='center',va='center',fontsize=fs,
                color=INK,linespacing=1.22,zorder=3)
    def arr(ax,x1,y1,x2,y2,c='#374151',lw=1.0):
        ax.add_patch(patches.FancyArrowPatch((x1,y1),(x2,y2),arrowstyle='-|>',mutation_scale=8,
                     lw=lw,color=c,shrinkA=1,shrinkB=1,zorder=1))

    # ---------- panel (a) ----------
    ax=fig.add_subplot(gs[0]); ax.set_xlim(0,6.9); ax.set_ylim(0,3.1); ax.axis('off')
    ax.text(0.03,2.98,'(a)  Detection–Trust Boundary',fontsize=8.8,fontweight='bold',color=BLUE)
    y=1.85; w=1.42; h=0.72
    box(ax,0.08,y,w,h,['KERNEL EVENT','syscall / LSM hook'],'#DBEAFE',fs=6.6)
    box(ax,1.82,y,w,h,['OBSERVATION  O(e)','kprobe / tracepoint'],'#DCFCE7',fs=6.4)
    box(ax,3.56,y,w,h,['POLICY DECISION  P(e)','condition + metadata'],'#FEF3C7',fs=6.3)
    box(ax,5.42,2.20,1.38,0.48,['ALERT  D(e)=1'],'#BBF7D0',fs=7.0)
    box(ax,5.42,1.62,1.38,0.48,['NO ALERT  D(e)=0'],'#FECACA',fs=7.0)
    arr(ax,1.50,y+.36,1.82,y+.36); arr(ax,3.24,y+.36,3.56,y+.36)
    arr(ax,4.98,y+.45,5.42,2.44); arr(ax,4.98,y+.23,5.42,1.86,c=RED)
    box(ax,0.08,0.80,w,0.58,['ATTACKER','privileged workload'],'#FEE2E2',fs=6.4)
    arr(ax,0.79,1.38,0.79,y)
    box(ax,3.15,0.58,2.25,0.82,
        ['TRUST ANCHORS (delegated inputs)',
         'TB-01 privilege   TB-02 allowlist',
         'TB-03 telemetry   TB-04 name',
         'TB-05 cross-layer   TB-06 snapshot'],'#FFE4E6',fs=5.9)
    arr(ax,4.28,1.40,4.28,y)
    ax.text(3.45,0.14,'GAP:  O(e)=1 but P(e)=0 because P trusts an anchor the attacker can invalidate',
            ha='center',fontsize=6.8,fontweight='bold',color=RED)

    # ---------- panel (b) ----------
    ax=fig.add_subplot(gs[1]); ax.set_xlim(0,6.9); ax.set_ylim(0,2.85); ax.axis('off')
    ax.text(0.03,2.73,'(b)  DTB-Audit pipeline',fontsize=8.8,fontweight='bold',color=BLUE)
    st=[(0.08,'INPUT','Falco / Tetragon','/ Tracee policies','#DBEAFE'),
        (1.46,'PARSE','YAML + macro','expansion','#DCFCE7'),
        (2.84,'NORMALISE','shared','observable vocab.','#FEF3C7'),
        (4.22,'CHECK','six trust-anchor','checks','#FFE4E6'),
        (5.60,'SCORE','TDS → verdict','+ report','#E0E7FF')]
    for x,a,b_,c_,col in st: box(ax,x,1.32,1.18,0.92,[a,b_,c_],col,fs=6.4)
    for i in range(4): arr(ax,st[i][0]+1.18,1.78,st[i+1][0],1.78)
    box(ax,2.25,0.18,2.55,0.62,['25-technique corpus','coverage · gap ratio · CIs'],'#F3F4F6',fs=6.4)
    arr(ax,3.52,0.80,4.75,1.32,c=BLUE,lw=1.0)
    ax.text(3.45,2.45,'Every finding cites a literal policy fragment; rates are reproducible from checked-in inputs.',
            ha='center',fontsize=6.2,color='#4B5563')

    fig.savefig(OUT/'fig1_dtb_model.png',dpi=300,facecolor='white',edgecolor='none',bbox_inches='tight',pad_inches=0.04)
    plt.close(fig)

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

def f9():
    fig=plt.figure(figsize=(6.9,4.4),facecolor='white'); fig.patch.set_edgecolor('none')
    fig.subplots_adjust(left=0.01,right=0.99,top=0.96,bottom=0.03)
    gs=fig.add_gridspec(1,3,wspace=0.18)

    def panel(ax,title,x):
        ax.set_xlim(0,1); ax.set_ylim(0,1); ax.axis('off')
        ax.add_patch(patches.FancyBboxPatch((0.01,0.03),0.98,0.85,boxstyle='round,pad=0.01,rounding_size=0.02',
                     lw=0.9,ec='#374151',fc='#F9FAFB'))
        ax.text(0.03,0.94,title,fontsize=8.2,fontweight='bold',color=BLUE)

    # (a) rule text
    ax=fig.add_subplot(gs[0]); panel(ax,'(a) shipped rule',0)
    code=[
     '- rule: Drop and execute new binary',
     '  condition:',
     '    spawned_process',
     '    and container',
     '    and proc.is_exe_upper_layer=true',
     '    and not image in (allowed)',
     '  priority: CRITICAL',
    ]
    for i,l in enumerate(code):
        col=RED if 'is_exe_upper_layer' in l else INK
        fw='bold' if 'is_exe_upper_layer' in l else 'normal'
        ax.text(0.04,0.80-i*0.085,l,fontsize=6.1,fontfamily=MONO,color=col,fontweight=fw)

    # (b) extraction
    ax=fig.add_subplot(gs[1]); panel(ax,'(b) anchor extraction',1)
    rows=[
     ('TB-04','name polarity = negative'),
     ('TB-02','allowlist exclusion'),
     ('TB-05','no LSM cross-check'),
     ('','TDS = 0.16+0.18+0.16'),
     ('','rule non-robust'),
    ]
    for i,(k,v) in enumerate(rows):
        ax.text(0.04,0.80-i*0.11,k,fontsize=6.3,fontfamily=MONO,fontweight='bold',color=BLUE)
        ax.text(0.42,0.80-i*0.11,v,fontsize=5.9,fontfamily=MONO,color=INK)

    # (c) hardening
    ax=fig.add_subplot(gs[2]); panel(ax,'(c) DTB-Harden',2)
    rows=[
     'lsmhooks:',
     '  hook: file_open',
     '  matchArgs:',
     '    path: /proc/sys/...',
     'kprobes:',
     '  capset, setuid, setns',
     '-> event-time guard',
    ]
    for i,l in enumerate(rows):
        ax.text(0.04,0.80-i*0.093,l,fontsize=6.0,fontfamily=MONO,color=INK,
                fontweight='bold' if i in (1,6) else 'normal')

    fig.savefig(OUT/'fig9_code.png',dpi=300,facecolor='white',edgecolor='none',bbox_inches='tight',pad_inches=0.04)
    plt.close(fig)

for fn in [f1,f2,f3,f4,f5,f6,f7,f8,f9]: fn()
print('generated',len(list(OUT.glob('fig*.png'))),'figures')
