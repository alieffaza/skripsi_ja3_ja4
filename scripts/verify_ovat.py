import csv, json, sys
from pathlib import Path
import pandas as pd

BASE_JA3 = "b1d2998359164f89ebbc74f9c521c82f"
BASE_JA4 = "t13d060900_bcfe0a960bb4_c9e58cc61e36"
SCENARIOS = ["baseline", "grease", "extension_order", "cipher_order", "sigalg_order"]

runs_dir = Path.home() / "skripsi/runs"
reports_dir = Path.home() / "skripsi/reports"
reports_dir.mkdir(parents=True, exist_ok=True)

def load_gt_ports(gt_path: Path) -> set[int]:
    with gt_path.open(encoding="utf-8") as f:
        return {
            int(r["src_port"])
            for r in csv.DictReader(f)
            if r.get("status") == "SUCCESS" and r.get("src_port")
        }

def load_eve_dedup(eve_path: Path, gt_ports: set[int]) -> tuple[int, pd.DataFrame]:
    rows = []
    with eve_path.open(encoding="utf-8") as f:
        for line in f:
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("event_type") == "tls" and d.get("dest_port") == 8443:
                src_port = d.get("src_port")
                if src_port is None:
                    continue
                tls = d.get("tls", {})
                ja3_raw = tls.get("ja3")
                ja3 = ja3_raw.get("hash") if isinstance(ja3_raw, dict) else ja3_raw
                ja4 = tls.get("ja4")
                if ja3 or ja4:
                    rows.append({
                        "timestamp": d.get("timestamp", ""),
                        "src_port": int(src_port),
                        "ja3_hash": ja3 or "N/A",
                        "ja4_string": ja4 or "N/A",
                    })
    raw_count = len(rows)
    if not rows:
        return 0, pd.DataFrame(columns=["src_port", "ja3_hash", "ja4_string"])
    df = pd.DataFrame(rows).sort_values("timestamp")
    df = df[df["src_port"].isin(gt_ports)].drop_duplicates(subset=["src_port"], keep="first")
    return raw_count, df

def metrics(series: pd.Series, ref: str) -> tuple[float, float, int]:
    n = len(series)
    if n == 0:
        return 0.0, 0.0, 0
    s = (series == ref).sum() / n * 100.0
    return round(s, 2), round(100.0 - s, 2), int(series.nunique())

summaries = []
for sc in SCENARIOS:
    gt_matches = sorted(runs_dir.glob(f"ground_truth_{sc}_*.csv"))
    eve_path = runs_dir / f"eve_{sc}_50.json"
    if not gt_matches or not eve_path.is_file():
        print(f"[SKIP] {sc}: missing GT or EVE")
        continue
    gt_path = gt_matches[-1]
    gt_ports = load_gt_ports(gt_path)
    raw_rows, dedup = load_eve_dedup(eve_path, gt_ports)
    missing = len(gt_ports - set(dedup["src_port"]))

    s3, d3, v3 = metrics(dedup["ja3_hash"], BASE_JA3)
    s4, d4, v4 = metrics(dedup["ja4_string"], BASE_JA4)

    row = {
        "scenario": sc,
        "gt_file": gt_path.name,
        "n_gt_success": len(gt_ports),
        "eve_raw_rows": raw_rows,
        "n_dedup_analysis": len(dedup),
        "missing_ports_count": missing,
        "ja3_stability_pct": s3,
        "ja3_drift_pct": d3,
        "ja3_diversity": v3,
        "ja4_stability_pct": s4,
        "ja4_drift_pct": d4,
        "ja4_diversity": v4,
    }
    summaries.append(row)
    pd.DataFrame([row]).to_csv(reports_dir / f"summary_{sc}_50.csv", index=False)

if not summaries:
    print("[ERROR] No scenario summaries generated.")
    sys.exit(1)

out_df = pd.DataFrame(summaries)
out_csv = reports_dir / "ovat_50_summary.csv"
out_df.to_csv(out_csv, index=False)
print(out_df.to_string(index=False))
print("\nSaved:", out_csv)
