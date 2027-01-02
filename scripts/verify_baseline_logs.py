import argparse
import csv
import json
from pathlib import Path
import pandas as pd


def load_ground_truth(gt_path: Path) -> pd.DataFrame:
    if not gt_path.is_file():
        raise FileNotFoundError(f"Ground truth is not a file: {gt_path}")
    with gt_path.open(encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("status") == "SUCCESS"]
    df = pd.DataFrame(rows)
    if not df.empty:
        df["src_port"] = df["src_port"].astype(int)
    return df


def load_eve_tls(eve_path: Path, dest_port: int = 8443) -> pd.DataFrame:
    if not eve_path.is_file():
        raise FileNotFoundError(f"EVE log is not a file: {eve_path}")
    rows = []
    with eve_path.open(encoding="utf-8") as f:
        for line in f:
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("event_type") == "tls" and d.get("dest_port") == dest_port:
                tls = d.get("tls", {})
                ja3_raw = tls.get("ja3")
                ja3_hash = ja3_raw.get("hash") if isinstance(ja3_raw, dict) else ja3_raw
                ja4_str = tls.get("ja4")
                if ja3_hash or ja4_str:
                    rows.append({
                        "flow_id": d.get("flow_id"),
                        "timestamp": d.get("timestamp"),
                        "src_port": d.get("src_port"),
                        "dest_port": d.get("dest_port"),
                        "ja3_hash": ja3_hash if ja3_hash else "N/A",
                        "ja4_string": ja4_str if ja4_str else "N/A",
                    })
    return pd.DataFrame(rows)


def compute_metrics(series: pd.Series, ref_val: str | None) -> tuple[float, float, int]:
    n_total = len(series)
    if n_total == 0:
        return 0.0, 0.0, 0
    ref = ref_val if ref_val else series.mode().iloc[0]
    stable = (series == ref).sum()
    stability = (stable / n_total) * 100.0
    drift = 100.0 - stability
    diversity = int(series.nunique())
    return stability, drift, diversity


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify Suricata TLS logs with src_port deduplication")
    parser.add_argument("--eve", required=True, type=Path)
    parser.add_argument("--gt", required=True, type=Path)
    parser.add_argument("--baseline-ja3", default=None)
    parser.add_argument("--baseline-ja4", default=None)
    parser.add_argument("--out-csv", type=Path, default=None)
    args = parser.parse_args()

    gt_df = load_ground_truth(args.gt)
    eve_df = load_eve_tls(args.eve)
    raw_rows = len(eve_df)

    if not eve_df.empty and not gt_df.empty:
        eve_df = eve_df.sort_values("timestamp")
        matched = eve_df[eve_df["src_port"].isin(gt_df["src_port"])].copy()
        dedup = matched.drop_duplicates(subset=["src_port"], keep="first").copy()
    else:
        matched = pd.DataFrame()
        dedup = pd.DataFrame()

    n_gt = len(gt_df)
    n_dedup = len(dedup)
    missing_ports = sorted(set(gt_df["src_port"]) - set(dedup["src_port"])) if not gt_df.empty else []

    s_ja3, d_ja3, v_ja3 = compute_metrics(dedup["ja3_hash"], args.baseline_ja3) if n_dedup else (0.0, 0.0, 0)
    s_ja4, d_ja4, v_ja4 = compute_metrics(dedup["ja4_string"], args.baseline_ja4) if n_dedup else (0.0, 0.0, 0)

    print(f"GT Success (N)   : {n_gt}")
    print(f"EVE Raw Rows     : {raw_rows}")
    print(f"Matched Rows     : {len(matched)}")
    print(f"Deduped (1/port) : {n_dedup}")
    print(f"Missing Ports    : {missing_ports}")
    print(f"JA3  -> S={s_ja3:.2f}%, D={d_ja3:.2f}%, V={v_ja3}")
    print(f"JA4  -> S={s_ja4:.2f}%, D={d_ja4:.2f}%, V={v_ja4}")

    if args.out_csv:
        args.out_csv.parent.mkdir(parents=True, exist_ok=True)
        out_df = pd.DataFrame([{
            "gt_file": args.gt.name,
            "eve_file": args.eve.name,
            "n_gt_success": n_gt,
            "eve_raw_rows": raw_rows,
            "eve_matched_rows": len(matched),
            "n_dedup_analysis": n_dedup,
            "missing_ports_count": len(missing_ports),
            "ja3_stability_pct": round(s_ja3, 2),
            "ja3_drift_pct": round(d_ja3, 2),
            "ja3_diversity": v_ja3,
            "ja4_stability_pct": round(s_ja4, 2),
            "ja4_drift_pct": round(d_ja4, 2),
            "ja4_diversity": v_ja4,
        }])
        out_df.to_csv(args.out_csv, index=False)


if __name__ == "__main__":
    main()
