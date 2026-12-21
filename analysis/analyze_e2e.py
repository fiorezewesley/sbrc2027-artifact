"""Analysis of the end-to-end MQTT experiment (e2e/results/summary_e2e.csv).

Usage: python analysis/analyze_e2e.py e2e/results analysis/out
"""
import os, sys
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

res_dir = sys.argv[1] if len(sys.argv) > 1 else "e2e/results"
out_dir = sys.argv[2] if len(sys.argv) > 2 else "analysis/out"
os.makedirs(out_dir, exist_ok=True)
plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "font.size": 9, "axes.labelsize": 9, "legend.fontsize": 7.5, "xtick.labelsize": 8,
    "ytick.labelsize": 8, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.alpha": 0.3, "grid.linewidth": 0.5, "pdf.fonttype": 42,
})
MODES = ["plain", "abe_b64", "abe_bin", "hybrid"]
LBL = {"plain": "Plaintext", "abe_b64": "CP-ABE, Base64 (original)", "abe_bin": "CP-ABE, binary",
       "hybrid": "Hybrid (CP-ABE per epoch + AES-GCM)"}
COL = {"plain": "#7f7f7f", "abe_b64": "#c55a11", "abe_bin": "#1f4e79", "hybrid": "#548235"}
MRK = {"plain": "D", "abe_b64": "^", "abe_bin": "s", "hybrid": "o"}

S = pd.read_csv(os.path.join(res_dir, "summary_e2e.csv"))
# keep the newest run of each configuration
S = S.sort_values("run_id").groupby(["mode", "rate", "subs", "unauth"], as_index=False).last()
main = S[S.unauth == 0].copy()
main.to_csv(os.path.join(out_dir, "summary_e2e_clean.csv"), index=False)

lines = []
for _, r in main.sort_values(["subs", "rate", "mode"]).iterrows():
    lines.append(f"k={r.subs} rate={r.rate:5.0f}/s {r['mode']:8s}: delivered {r.delivered}/{r.n_sent * r.subs}, "
                 f"wire {r.wire_bytes_per_msg:6.0f} B, enc {r.enc_ms_mean:7.3f} ms, dec {r.dec_ms_mean} ms, "
                 f"latency p50 {r.lat_ms_p50:9.2f} p95 {r.lat_ms_p95:9.2f} p99 {r.lat_ms_p99:9.2f} ms, max queue {r.max_queue}")
u = S[S.unauth > 0]
for _, r in u.iterrows():
    lines.append(f"unauthorized subscriber, {r['mode']}: received {r.unauth_received}, decrypted {r.unauth_decrypted}")
lost = int(main.lost.sum())
lines.append(f"messages lost over all runs: {lost}; subscriber timeouts: {int(main.sub_timeouts.sum())}")

# sustainable rate per subscriber: highest tested rate whose p95 stays below 100 ms
for k in sorted(main.subs.unique()):
    for m in MODES:
        d = main[(main.subs == k) & (main["mode"] == m)].sort_values("rate")
        okr = d[d.lat_ms_p95 < 100].rate
        lines.append(f"k={k} {m}: highest tested rate with p95 < 100 ms = {okr.max() if len(okr) else 'none'} msg/s")

with open(os.path.join(out_dir, "key_numbers_e2e.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))

ks = sorted(main.subs.unique())
fig, ax = plt.subplots(1, len(ks), figsize=(2.3 * len(ks) + 0.6, 2.3), sharey=True, squeeze=False)
for j, k in enumerate(ks):
    a = ax[0][j]
    for m in MODES:
        d = main[(main.subs == k) & (main["mode"] == m)].sort_values("rate")
        if d.empty:
            continue
        a.plot(d.rate, d.lat_ms_p50, "-", c=COL[m], marker=MRK[m], ms=3, lw=1, label=LBL[m])
        a.plot(d.rate, d.lat_ms_p95, ":", c=COL[m], marker=MRK[m], ms=2, lw=0.8)
    a.set_xscale("log")
    a.set_yscale("log")
    a.set_xticks([1, 10, 25, 50, 100])
    a.set_xticklabels(["1", "10", "25", "50", "100"])
    a.minorticks_off()
    a.set_xlabel("Publication rate (msg/s)")
    a.set_title(f"({chr(97 + j)}) {k} subscriber{'s' if k > 1 else ''}", fontsize=9)
ax[0][0].set_ylabel("End-to-end latency (ms)\nsolid: p50, dotted: p95")
h, l = ax[0][0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=4, frameon=False, bbox_to_anchor=(0.5, -0.06))
fig.tight_layout(rect=(0, 0.08, 1, 1))
fig.savefig(os.path.join(out_dir, "fig_e2e_latency.pdf"), bbox_inches="tight")
fig.savefig(os.path.join(out_dir, "fig_e2e_latency.png"), dpi=200, bbox_inches="tight")
plt.close(fig)
print(f"[done] outputs in {out_dir}")
