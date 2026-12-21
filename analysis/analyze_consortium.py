"""Analysis of the consortium latency runs (consortium/results/latency_*.csv)
and of the deterministic gas comparison (gas/results/gas_ShanghaiVM.csv).

Usage (from the repository root):
  python analysis/analyze_consortium.py consortium/results gas/results analysis/out
"""
import glob, os, re, sys
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

lat_dir, gas_dir, out_dir = (sys.argv[1:4] + [None] * 3)[:3]
lat_dir = lat_dir or "consortium/results"
gas_dir = gas_dir or "gas/results"
out_dir = out_dir or "analysis/out"
os.makedirs(out_dir, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "font.size": 9, "axes.labelsize": 9, "legend.fontsize": 7.5,
    "xtick.labelsize": 8, "ytick.labelsize": 8,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.alpha": 0.3, "grid.linewidth": 0.5, "pdf.fonttype": 42,
})
COL = {"V3": "#c55a11", "V4": "#1f4e79"}
lines = []


def ci95(x):
    x = np.asarray(x, float)
    return 0.0 if len(x) < 2 else stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x))


# ------------------------------------------------------------------ latency
# Runs are selected through results/runs_manifest.csv (block period, delay, status),
# so interrupted runs are excluded and the two block periods are kept apart.
man_f = os.path.join(lat_dir, "runs_manifest.csv")
if os.path.exists(man_f):
    M = pd.read_csv(man_f)
    M = M[M.status.isin(["complete", "partial"])]
    parts = []
    for _, m in M.iterrows():
        d = pd.read_csv(os.path.join(lat_dir, m.file))
        d["block_period_s"], d["delay_ms"], d["status"] = m.block_period_s, m.delay_ms, m.status
        parts.append(d)
    lat = pd.concat(parts, ignore_index=True)
    metrics = ["req_confirm_ms", "req_seen_aa_ms", "grant_confirm_ms", "key_at_sub_ms"]
    rows = []
    for (bp, dl, c), g in lat.groupby(["block_period_s", "delay_ms", "contract"]):
        r = {"block_period_s": bp, "delay_ms": dl, "contract": c, "n": len(g),
             "status": g.status.iloc[0]}
        for m in metrics:
            r[m + "_mean"] = g[m].mean()
            r[m + "_ci95"] = ci95(g[m])
            r[m + "_median"] = g[m].median()
            r[m + "_p95"] = np.percentile(g[m], 95)
        # onboarding expressed in block periods (rounded): 2 = request block + grant block
        k = np.rint(g["key_at_sub_ms"] / (1000.0 * bp)).astype(int)
        for b in (2, 3, 4):
            r[f"share_{b}_blocks"] = (k == b).mean()
        r["req_gas"] = g["req_gas"].median()
        r["grant_gas"] = g["grant_gas"].median()
        rows.append(r)
    S = pd.DataFrame(rows).sort_values(["block_period_s", "delay_ms", "contract"])
    S.to_csv(os.path.join(out_dir, "summary_consortium_latency.csv"), index=False)
    for _, r in S.iterrows():
        lines.append(f"T={r.block_period_s:.0f}s delay={r.delay_ms:4.0f} ms {r.contract} (n={r.n}{', partial' if r.status == 'partial' else ''}): "
                     f"key at subscriber {r.key_at_sub_ms_mean:7.1f} ± {r.key_at_sub_ms_ci95:5.1f} ms "
                     f"(median {r.key_at_sub_ms_median:.0f}, p95 {r.key_at_sub_ms_p95:.0f}); "
                     f"2/3/4 blocks = {r.share_2_blocks:.0%}/{r.share_3_blocks:.0%}/{r.share_4_blocks:.0%}")

    # V3 vs V4 difference at equal conditions (Welch t-test)
    for (bp, dl), g in lat[lat.status == "complete"].groupby(["block_period_s", "delay_ms"]):
        a, b = g[g.contract == "V3"].key_at_sub_ms, g[g.contract == "V4"].key_at_sub_ms
        t, pv = stats.ttest_ind(a, b, equal_var=False)
        lines.append(f"T={bp:.0f}s delay={dl:.0f}: V3-V4 = {a.mean() - b.mean():6.1f} ms (Welch p={pv:.2g})")

    fig, ax = plt.subplots(1, 2, figsize=(6.2, 2.4), gridspec_kw={"width_ratios": [2.2, 1]})
    one = lat[(lat.block_period_s == 1) & (lat.status == "complete")]
    delays = sorted(one.delay_ms.unique())
    pos = np.arange(len(delays))
    for i, (c, off) in enumerate([("V3", -0.18), ("V4", 0.18)]):
        data = [one[(one.delay_ms == d) & (one.contract == c)].key_at_sub_ms / 1000 for d in delays]
        bp_ = ax[0].boxplot(data, positions=pos + off, widths=0.3, patch_artist=True,
                            showfliers=True, flierprops={"markersize": 2})
        for b in bp_["boxes"]:
            b.set_facecolor(COL[c]); b.set_alpha(0.75)
        for med in bp_["medians"]:
            med.set_color("black")
        ax[0].plot([], [], "s", c=COL[c], label=c)
    ax[0].set_xticks(pos)
    ax[0].set_xticklabels([f"{d:.0f}" for d in delays])
    ax[0].set_xlabel("One-way delay between organizations (ms)")
    ax[0].set_ylabel("Request → key at subscriber (s)")
    ax[0].set_title("(a) Block period 1 s", fontsize=9)
    ax[0].axhline(2.0, ls=":", lw=0.8, c="gray")
    ax[0].legend(frameon=False, loc="upper left")
    two = S[(S.delay_ms == 0)]
    for c, off in [("V3", -0.15), ("V4", 0.15)]:
        d = two[two.contract == c].sort_values("block_period_s")
        ax[1].bar(np.arange(len(d)) + off, d.key_at_sub_ms_mean / 1000, 0.3,
                  yerr=d.key_at_sub_ms_ci95 / 1000, color=COL[c], capsize=2, label=c)
    ax[1].set_xticks(range(len(two.block_period_s.unique())))
    ax[1].set_xticklabels([f"{b:.0f} s" for b in sorted(two.block_period_s.unique())])
    ax[1].set_xlabel("QBFT block period")
    ax[1].set_title("(b) No added delay", fontsize=9)
    ax[1].legend(frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_consortium_latency.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(out_dir, "fig_consortium_latency.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"[in] {len(M)} runs from the manifest")
else:
    print(f"[info] no runs_manifest.csv in {lat_dir}")

# ------------------------------------------------------------------ gas
gf = os.path.join(gas_dir, "gas_ShanghaiVM.csv")
if os.path.exists(gf):
    G = pd.read_csv(gf)

    def gas(ctr, op, param=None):
        d = G[(G.contract == ctr) & (G.operation == op)]
        if param is not None:
            d = d[d.parameter.astype(str) == param]
        return int(d.gas.iloc[0])

    v3_req, v3_grant = gas("V3", "requestAccess (subsequent)"), gas("V3", "grantEncryptedKey")
    v4_req = gas("V4", "requestAccess (subsequent)")
    v4_grant_poc = gas("V4", "grantKey", "encUSK=2708 B (PoC envelope)")
    v4_grant = gas("V4", "grantKey (main)")
    v3_msg, v4_msg = gas("V3", "storeProtectedMessage"), gas("V4", "recordMessage")
    v4_epoch = gas("V4", "recordEpochRoot")
    v3_cons, v4_cons = gas("V3", "storeConsumptionEvent"), gas("V4", "recordConsumption")
    lines += [
        f"onboarding (request+grant): V3 {v3_req + v3_grant:,} gas; V4 {v4_req + v4_grant:,} gas "
        f"-> {(v3_req + v3_grant) / (v4_req + v4_grant):.1f}x lower",
        f"grant: V3 {v3_grant:,}; V4 same 2708-B envelope via event {v4_grant_poc:,} "
        f"({v3_grant / v4_grant_poc:.1f}x, storage->event); V4 compact 305 B {v4_grant:,} "
        f"({v3_grant / v4_grant:.1f}x total)",
        f"integrity per message: V3 {v3_msg:,}; V4 event {v4_msg:,}; V4 epoch root of 60 msgs "
        f"{v4_epoch / 60:,.0f} per message ({v3_msg / (v4_epoch / 60):.0f}x lower)",
        f"consumption: V3 {v3_cons:,} per message; V4 {v4_cons:,} per epoch",
    ]
    sc = G[G.operation.str.startswith("getPendingAccessRequests")].copy()
    sc["n"] = sc.parameter.str.extract(r"n=(\d+)").astype(int)
    sl, ic, r, *_ = stats.linregress(sc.n, sc.gas)
    lines.append(f"V3 pending scan (eth_call): {ic:,.0f} + {sl:,.0f}*n gas (R2={r**2:.5f}); "
                 f"exceeds a 30M block gas limit at n~{(30e6 - ic) / sl:,.0f} requests")
    ch = os.path.join(gas_dir, "checks_ShanghaiVM.csv")
    if os.path.exists(ch):
        C = pd.read_csv(ch)
        lines.append(f"functional/authorization checks: {int(C['pass'].sum())}/{len(C)} passed")

    # figure: per-operation gas, log scale
    items = [("Access\nrequest", v3_req, v4_req), ("Key\ngrant", v3_grant, v4_grant),
             ("Integrity\n/ message", v3_msg, v4_epoch / 60), ("Consumption\n/ message", v3_cons, v4_cons / 60)]
    fig, ax = plt.subplots(figsize=(3.6, 2.4))
    x = np.arange(len(items))
    w = 0.38
    ax.bar(x - w / 2, [i[1] for i in items], w, color=COL["V3"], label="V3 (prototype)")
    ax.bar(x + w / 2, [i[2] for i in items], w, color=COL["V4"], label="V4")
    for xi, (_, a, b) in zip(x, items):
        ax.annotate((f"{a / b:.1f}×" if a / b < 10 else f"{a / b:.0f}×"), (xi + w / 2, b), textcoords="offset points", xytext=(0, 2),
                    ha="center", fontsize=6.5)
    ax.set_xticks(x)
    ax.set_xticklabels([i[0] for i in items], fontsize=7)
    ax.set_yscale("log")
    ax.set_ylabel("Gas")
    ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_gas_v3_v4.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(out_dir, "fig_gas_v3_v4.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)

with open(os.path.join(out_dir, "key_numbers_consortium.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))
