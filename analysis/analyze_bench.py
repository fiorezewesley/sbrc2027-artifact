"""Analysis of the SBRC 2027 crypto benchmark (bench/results).

Reads the newest bench_<ts>.csv (in-process, L1) and layers_<ts>.csv (L2/L3),
writes summary tables (CSV + LaTeX-ready numbers) and vector figures.

Usage (from the repository root):
    python analysis/analyze_bench.py bench/results analysis/out
"""
import glob
import os
import sys

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

res_dir = sys.argv[1] if len(sys.argv) > 1 else "bench/results"
out_dir = sys.argv[2] if len(sys.argv) > 2 else "analysis/out"
os.makedirs(out_dir, exist_ok=True)

plt.rcParams.update({
    "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "font.size": 9, "axes.labelsize": 9, "legend.fontsize": 7.5,
    "xtick.labelsize": 8, "ytick.labelsize": 8,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.alpha": 0.3, "grid.linewidth": 0.5,
    "pdf.fonttype": 42,
})
COL = {"b64": "#c55a11", "bin": "#1f4e79", "hybrid": "#548235", "plain": "#7f7f7f"}
MRK = {"b64": "^", "bin": "s", "hybrid": "o", "plain": "D"}
LBL = {"b64": "CP-ABE, Base64 (original)", "bin": "CP-ABE, binary",
       "hybrid": "Hybrid (AES-GCM per reading)", "plain": "Plaintext"}


def newest(pattern):
    files = sorted(glob.glob(os.path.join(res_dir, pattern)))
    if not files:
        sys.exit(f"no file matching {pattern} in {res_dir}")
    return files[-1]


def ci95(x):
    x = np.asarray(x, dtype=float)
    if len(x) < 2:
        return 0.0
    return stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x))


def summarize(df, keys):
    g = df.groupby(keys)
    s = g["time_us"].agg(n="count", mean="mean", median="median", sd="std",
                         p95=lambda x: np.percentile(x, 95)).reset_index()
    s["ci95"] = g["time_us"].apply(ci95).values
    s["out_bytes"] = g["out_bytes"].mean().values
    s["ok_rate"] = g["ok"].mean().values
    for c in ["mean", "median", "sd", "p95", "ci95"]:
        s[c + "_ms"] = s[c] / 1000.0
    return s


bench_f = newest("bench_*.csv")
b = pd.read_csv(bench_f)
print(f"[in] {bench_f}: {len(b)} rows")

# ------------------------------------------------------------------ correctness
bad = b[(b["ok"] == 0)]
print(f"[check] rows with ok=0: {len(bad)}")
if len(bad):
    print(bad.groupby(["experiment", "mode", "op", "policy_op"]).size())

# ------------------------------------------------------------------ tables
tabs = {
    "setup_keygen": summarize(b[b.experiment.isin(["setup", "keygen"])],
                              ["experiment", "op", "n_attrs"]),
    "payload": summarize(b[b.experiment == "payload"],
                         ["mode", "op", "plaintext_bytes"]),
    "policy": summarize(b[b.experiment == "policy"],
                        ["mode", "policy_op", "op", "n_attrs"]),
    "negative": summarize(b[b.experiment == "negative"],
                          ["policy_op", "n_attrs"]),
}
for name, t in tabs.items():
    t.to_csv(os.path.join(out_dir, f"summary_{name}.csv"), index=False)
    print(f"[out] summary_{name}.csv ({len(t)} rows)")

pay = tabs["payload"]
pol = tabs["policy"]


# ------------------------------------------------------------------ fitted size models
def fit(x, y):
    sl, ic, r, *_ = stats.linregress(x, y)
    return ic, sl, r ** 2


lines = []
for mode, op in [("b64", "encrypt"), ("bin", "encrypt"), ("hybrid", "dem_encrypt")]:
    d = pay[(pay["mode"] == mode) & (pay["op"] == op)]
    ic, sl, r2 = fit(d["plaintext_bytes"], d["out_bytes"])
    lines.append(f"size[{mode}] = {ic:.1f} + {sl:.4f}*S  (R2={r2:.5f})")
for mode in ["b64", "bin"]:
    for op_ in ["and", "or"]:
        d = pol[(pol["mode"] == mode) & (pol["policy_op"] == op_) & (pol["op"] == "encrypt")]
        ic, sl, r2 = fit(d["n_attrs"], d["out_bytes"])
        lines.append(f"ct_size[{mode},{op_}] = {ic:.1f} + {sl:.2f}*n  (R2={r2:.5f})")
        for o in ["encrypt", "decrypt"]:
            d2 = pol[(pol["mode"] == mode) & (pol["policy_op"] == op_) & (pol["op"] == o)]
            ic, sl, r2 = fit(d2["n_attrs"], d2["mean_ms"])
            lines.append(f"time_{o}[{mode},{op_}] = {ic:.3f} + {sl:.3f}*n ms  (R2={r2:.4f})")
d = tabs["setup_keygen"]
d = d[d.experiment == "keygen"]
ic, sl, r2 = fit(d["n_attrs"], d["mean_ms"])
lines.append(f"keygen = {ic:.3f} + {sl:.3f}*n ms  (R2={r2:.4f})")
ic, sl, r2 = fit(d["n_attrs"], d["out_bytes"])
lines.append(f"usk_size = {ic:.1f} + {sl:.2f}*n bytes  (R2={r2:.5f})")

# ------------------------------------------------------------------ layers (L1 vs L2 vs L3)
layers_f = sorted(glob.glob(os.path.join(res_dir, "layers_*.csv")))
lay = None
if layers_f:
    lay = pd.read_csv(layers_f[-1])
    print(f"[in] {layers_f[-1]}: {len(lay)} rows")
    l1 = b[(b.experiment == "payload") & (b["mode"] == "b64") & (b.plaintext_bytes == 24)]
    rows = []
    for op in ["encrypt", "decrypt"]:
        x = l1[l1.op == op]["time_us"]
        rows.append(("in_process", op, x.mean() / 1e3, ci95(x) / 1e3, x.median() / 1e3))
        for layer in ["process", "docker_exec"]:
            x = lay[(lay.layer == layer) & (lay.op == op)]["time_us"]
            rows.append((layer, op, x.mean() / 1e3, ci95(x) / 1e3, x.median() / 1e3))
    lay_s = pd.DataFrame(rows, columns=["layer", "op", "mean_ms", "ci95_ms", "median_ms"])
    lay_s.to_csv(os.path.join(out_dir, "summary_layers.csv"), index=False)
    for op in ["encrypt", "decrypt"]:
        v = lay_s[lay_s.op == op].set_index("layer")["mean_ms"]
        tot = v["docker_exec"]
        lines.append(
            f"layers[{op}] in_process={v['in_process']:.3f} ms, process={v['process']:.2f} ms, "
            f"docker_exec={tot:.2f} ms -> crypto share={100 * v['in_process'] / tot:.1f}%, "
            f"process start-up={100 * (v['process'] - v['in_process']) / tot:.1f}%, "
            f"docker exec={100 * (tot - v['process']) / tot:.1f}%")

# ------------------------------------------------------------------ headline numbers
for S in [24, 120, 256, 4096]:
    near = pay.iloc[(pay.plaintext_bytes - S).abs().argsort()[:1]]["plaintext_bytes"].iloc[0]
    for mode, op in [("b64", "encrypt"), ("bin", "encrypt"), ("hybrid", "dem_encrypt")]:
        r = pay[(pay["mode"] == mode) & (pay.op == op) & (pay.plaintext_bytes == near)].iloc[0]
        lines.append(f"S={near:5d} {mode:6s}: out={r.out_bytes:7.0f} B "
                     f"(+{100 * (r.out_bytes - near) / near:7.1f}%), enc={r.mean_ms:.3f} ms, "
                     f"max rate ~{1000 / r.mean_ms:,.0f} msg/s per core")
k = pay[(pay["mode"] == "hybrid") & (pay.op.isin(["kem_encrypt", "kem_decrypt"]))]
for _, r in k.iterrows():
    lines.append(f"hybrid {r.op}: {r.mean_ms:.3f} ms, {r.out_bytes:.0f} B (once per epoch)")

with open(os.path.join(out_dir, "key_numbers.txt"), "w") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines))

# ------------------------------------------------------------------ Fig: size by payload
fig, ax = plt.subplots(1, 2, figsize=(6.0, 2.4))
x0 = sorted(pay.plaintext_bytes.unique())
ax[0].plot(x0, x0, "-", c=COL["plain"], marker=MRK["plain"], ms=2.5, lw=1, label=LBL["plain"])
for mode, op in [("b64", "encrypt"), ("bin", "encrypt"), ("hybrid", "dem_encrypt")]:
    d = pay[(pay["mode"] == mode) & (pay.op == op)].sort_values("plaintext_bytes")
    ax[0].plot(d.plaintext_bytes, d.out_bytes, "-", c=COL[mode], marker=MRK[mode], ms=2.5,
               lw=1, label=LBL[mode])
    ov = 100 * (d.out_bytes - d.plaintext_bytes) / d.plaintext_bytes
    ax[1].plot(d.plaintext_bytes, ov, "-", c=COL[mode], marker=MRK[mode], ms=2.5, lw=1)
for a in ax:
    a.set_xscale("log", base=2)
    a.set_xlabel("Plaintext size (bytes)")
ax[0].set_yscale("log", base=2)
ax[0].set_ylabel("Protected size (bytes)")
ax[0].set_title("(a) Protected payload size", fontsize=9)
ax[1].set_yscale("log")
ax[1].set_ylabel("Size overhead (%)")
ax[1].set_title("(b) Relative overhead", fontsize=9)
h, l = ax[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=4, frameon=False, bbox_to_anchor=(0.5, -0.04))
fig.tight_layout(rect=(0, 0.08, 1, 1))
fig.savefig(os.path.join(out_dir, "fig_size_modes.pdf"), bbox_inches="tight")
fig.savefig(os.path.join(out_dir, "fig_size_modes.png"), dpi=200, bbox_inches="tight")
plt.close(fig)

# ------------------------------------------------------------------ Fig: policy complexity
fig, ax = plt.subplots(1, 3, figsize=(6.6, 2.3))
for op_, ls in [("and", "-"), ("or", "--")]:
    d = pol[(pol["mode"] == "bin") & (pol.policy_op == op_) & (pol.op == "encrypt")].sort_values("n_attrs")
    ax[0].plot(d.n_attrs, d.out_bytes, ls, c=COL["bin"], marker="s", ms=2.5, lw=1, label=op_.upper())
    for o, c in [("encrypt", COL["bin"]), ("decrypt", COL["b64"])]:
        d = pol[(pol["mode"] == "bin") & (pol.policy_op == op_) & (pol.op == o)].sort_values("n_attrs")
        ax[1 if o == "encrypt" else 2].errorbar(d.n_attrs, d.mean_ms, yerr=d.ci95_ms, fmt=ls,
                                                c=c, marker="s", ms=2.5, lw=1, capsize=1.5,
                                                label=op_.upper())
ax[0].set_ylabel("Ciphertext size (bytes)")
ax[0].set_title("(a) Size", fontsize=9)
ax[1].set_ylabel("Time (ms)")
ax[1].set_title("(b) Encryption", fontsize=9)
ax[2].set_title("(c) Decryption", fontsize=9)
for a in ax:
    a.set_xlabel("Attributes in policy")
    a.legend(frameon=False)
fig.tight_layout()
fig.savefig(os.path.join(out_dir, "fig_policy_inprocess.pdf"), bbox_inches="tight")
fig.savefig(os.path.join(out_dir, "fig_policy_inprocess.png"), dpi=200, bbox_inches="tight")
plt.close(fig)

# ------------------------------------------------------------------ Fig: latency layers
if lay is not None:
    fig, ax = plt.subplots(figsize=(3.3, 2.2))
    order = ["in_process", "process", "docker_exec"]
    names = ["In-process\n(primitive)", "Process\n(inside container)", "docker exec\n(prototype)"]
    w = 0.38
    for i, (op, c) in enumerate([("encrypt", COL["bin"]), ("decrypt", COL["b64"])]):
        d = lay_s[lay_s.op == op].set_index("layer").loc[order]
        xs = np.arange(len(order)) + (i - 0.5) * w
        ax.bar(xs, d.mean_ms, w, yerr=d.ci95_ms, color=c, capsize=2, label=op.capitalize())
        for xv, yv in zip(xs, d.mean_ms):
            ax.annotate(f"{yv:.1f}" if yv >= 1 else f"{yv:.2f}", (xv, yv),
                        textcoords="offset points", xytext=(0, 2), ha="center", fontsize=6.5)
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels(names, fontsize=7)
    ax.set_yscale("log")
    ax.set_ylabel("Time per operation (ms)")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_latency_layers.pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(out_dir, "fig_latency_layers.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)

print(f"[done] outputs in {out_dir}")
