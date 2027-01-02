import csv
import glob
import json
import os
import sys
from collections import Counter
from datetime import datetime

run_dir = sys.argv[1]
eve_in = os.path.join(run_dir, "eve_ovat_grease.json")
eve_out = os.path.join(run_dir, "eve_ovat_grease_filtered.json")

# Cari CSV ground truth di run_dir atau parent runs/ovat
gt_candidates = (
    glob.glob(os.path.join(run_dir, "*ground_truth*grease*.csv"))
    + glob.glob(os.path.join(run_dir, "ground_truth*.csv"))
    + glob.glob("/home/za/skripsi/runs/ovat/*ground_truth*grease*.csv")
)

windows = []
for p in sorted(set(gt_candidates)):
    try:
        with open(p, encoding="utf-8") as f:
            reader = csv.DictReader(f)
            starts, ends = [], []
            for row in reader:
                s = row.get("start_epoch") or row.get("start_epoch_utc")
                e = row.get("end_epoch") or row.get("end_epoch_utc")
                if s and e:
                    starts.append(int(float(s)))
                    ends.append(int(float(e)))
            if starts and ends:
                windows.append((min(starts) - 2, max(ends) + 5))
    except Exception:
        pass

if not windows and len(sys.argv) >= 4:
    windows.append((int(sys.argv[2]) - 2, int(sys.argv[3]) + 5))

def in_window(ts_str):
    if not windows or not ts_str:
        return True
    try:
        dt = datetime.fromisoformat(ts_str)
        ep = dt.timestamp()
        return any(lo <= ep <= hi for lo, hi in windows)
    except Exception:
        return True

kept = []
tls_rows = []
with open(eve_in, encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if not s:
            continue
        try:
            d = json.loads(s)
        except Exception:
            continue
        if d.get("dest_port") == 8443 and in_window(d.get("timestamp", "")):
            kept.append(d)
            if d.get("event_type") == "tls":
                tls = d.get("tls", {})
                ja3_obj = tls.get("ja3")
                ja3 = ja3_obj.get("hash") if isinstance(ja3_obj, dict) else ja3_obj
                tls_rows.append((d.get("src_port"), ja3, tls.get("ja4")))

with open(eve_out, "w", encoding="utf-8") as out:
    for d in kept:
        out.write(json.dumps(d) + "\n")

dedup = {}
for sp, ja3, ja4 in tls_rows:
    if sp not in dedup:
        dedup[sp] = (ja3, ja4)

vals = list(dedup.values())
print(f"[+] Windows dipakai   : {windows if windows else 'NONE (tanpa filter waktu)'}")
print(f"[+] Kept events (8443): {len(kept)}")
print(f"[+] Raw TLS (8443)    : {len(tls_rows)}")
print(f"[+] Dedup src_port    : {len(vals)}")
print("JA3 counts:", dict(Counter(v[0] for v in vals)))
print("JA4 counts:", dict(Counter(v[1] for v in vals)))
