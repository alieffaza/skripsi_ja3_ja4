from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

CSV_PATH = Path("/home/za/skripsi/reports/ovat_50_summary.csv")
FIG_DIR = Path("/home/za/skripsi/reports/figures")
FIG_DIR.mkdir(parents=True, exist_ok=True)

ORDER = ["baseline", "grease", "extension_order", "cipher_order", "sigalg_order"]
LABELS = {
    "baseline": "Baseline",
    "grease": "GREASE",
    "extension_order": "Extension\nOrder",
    "cipher_order": "Cipher\nOrder",
    "sigalg_order": "SigAlg\nOrder",
}

df = pd.read_csv(CSV_PATH)
df["scenario"] = pd.Categorical(df["scenario"], categories=ORDER, ordered=True)
df = df.sort_values("scenario").reset_index(drop=True)

x = np.arange(len(df))
w = 0.36
xticks = [LABELS.get(str(s), str(s)) for s in df["scenario"]]

plt.rcParams.update({
    "font.size": 10,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

fig, axes = plt.subplots(1, 3, figsize=(15.2, 4.9), dpi=300)
fig.patch.set_facecolor("white")

# 1. Stability Rate (S)
ax = axes[0]
b1 = ax.bar(x - w / 2, df["ja3_stability_pct"], w, label="JA3", color="#1f4e78")
b2 = ax.bar(x + w / 2, df["ja4_stability_pct"], w, label="JA4", color="#2e8b57")
ax.set_title("Stability Rate (S)", fontweight="bold")
ax.set_ylabel("Persentase (%)")
ax.set_ylim(0, 118)
ax.set_xticks(x)
ax.set_xticklabels(xticks)
ax.grid(axis="y", linestyle="--", alpha=0.4)
ax.legend(frameon=False, loc="upper right")
for bars in (b1, b2):
    for bar in bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 2.5, f"{h:.1f}%",
                ha="center", va="bottom", fontsize=8.5)

# 2. Drift Rate (D = 100% - S)
ax = axes[1]
b1 = ax.bar(x - w / 2, df["ja3_drift_pct"], w, label="JA3", color="#c0392b")
b2 = ax.bar(x + w / 2, df["ja4_drift_pct"], w, label="JA4", color="#e67e22")
ax.set_title("Drift Rate (D = 100% - S)", fontweight="bold")
ax.set_ylabel("Persentase (%)")
ax.set_ylim(0, 118)
ax.set_xticks(x)
ax.set_xticklabels(xticks)
ax.grid(axis="y", linestyle="--", alpha=0.4)
ax.legend(frameon=False, loc="upper right")
for bars in (b1, b2):
    for bar in bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 2.5, f"{h:.1f}%",
                ha="center", va="bottom", fontsize=8.5)

# 3. Diversity Index (V)
ax = axes[2]
b1 = ax.bar(x - w / 2, df["ja3_diversity"], w, label="JA3", color="#34495e")
b2 = ax.bar(x + w / 2, df["ja4_diversity"], w, label="JA4", color="#16a085")
ax.set_title("Diversity Index (V)", fontweight="bold")
ax.set_ylabel("Jumlah Hash/String Unik")
vmax = max(int(df["ja3_diversity"].max()), int(df["ja4_diversity"].max()), 1)
ax.set_ylim(0, vmax + 1.2)
ax.set_yticks(range(0, vmax + 2))
ax.set_xticks(x)
ax.set_xticklabels(xticks)
ax.grid(axis="y", linestyle="--", alpha=0.4)
ax.legend(frameon=False, loc="upper right")
for bars in (b1, b2):
    for bar in bars:
        h = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, h + 0.12, f"{int(h)}",
                ha="center", va="bottom", fontsize=9)

fig.suptitle(
    "Perbandingan Metrik OVAT TLS Fingerprint (Suricata 8.0.9, Loopback 127.0.0.1:8443, N=50/skenario, dedup 1/src_port)",
    fontsize=11.5, fontweight="bold", y=1.02
)
fig.text(
    0.5, -0.04,
    "Catatan: cipher_order memicu drift JA3 penuh (b1d2998359164f89ebbc74f9c521c82f -> 8ef693d1968095fb8b7986a3561f30ed). "
    "grease, extension_order, dan sigalg_order mencerminkan perilaku wrapper ssl.SSLContext pada loopback.",
    ha="center", fontsize=8.5, style="italic", color="#444444"
)

plt.tight_layout()
out_png = FIG_DIR / "ovat_50_sdv_comparison.png"
out_pdf = FIG_DIR / "ovat_50_sdv_comparison.pdf"
plt.savefig(out_png, bbox_inches="tight")
plt.savefig(out_pdf, bbox_inches="tight")
print("Saved:", out_png)
print("Saved:", out_pdf)
