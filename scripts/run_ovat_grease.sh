#!/usr/bin/env bash
set -euo pipefail

SCENARIO="grease"
TARGET_HOST="127.0.0.1"
TARGET_PORT="8443"
COUNT="${COUNT:-50}"
DELAY="${DELAY:-0.2}"

EVE_SRC="/var/log/suricata/eve.json"
PYTHON_BIN="/home/za/skripsi/skipsi-venv/bin/python3"
OUT_DIR="/home/za/skripsi/runs/ovat"
RUN_USER="${SUDO_USER:-za}"

# Sesuaikan bila generator/klien OVAT Anda berada di path/modul lain
CLIENT_SCRIPT="${CLIENT_SCRIPT:-/home/za/skripsi/scripts/ovat_client.py}"

TS=$(date -u +"%Y%m%dT%H%M%SZ")
RUN_DIR="$OUT_DIR/ovat_${SCENARIO}_${TS}"
LOG_DIR="$RUN_DIR/logs"
mkdir -p "$LOG_DIR"
chown -R "$RUN_USER:$RUN_USER" "$RUN_DIR"

SNAP_EVE="$RUN_DIR/eve_ovat_${SCENARIO}.json"
GT_CSV="$RUN_DIR/ground_truth_ovat_${SCENARIO}.csv"
MANIFEST_JSON="$RUN_DIR/manifest_ovat_${SCENARIO}.json"
METRICS_JSON="$RUN_DIR/metrics_ovat_${SCENARIO}.json"

if [ ! -x "$PYTHON_BIN" ]; then
  echo "[!] PYTHON_BIN tidak ditemukan/executable: $PYTHON_BIN" >&2
  exit 1
fi

if ! sudo test -r "$EVE_SRC"; then
  echo "[!] Tidak bisa membaca $EVE_SRC (cek sudo/permission)." >&2
  exit 1
fi

if [ ! -f "$CLIENT_SCRIPT" ]; then
  echo "[!] CLIENT_SCRIPT tidak ditemukan: $CLIENT_SCRIPT" >&2
  echo "    Set CLIENT_SCRIPT=/path/ke/klien_ovat.py sebelum menjalankan skrip ini." >&2
  exit 1
fi

START_LINES=$(sudo wc -l < "$EVE_SRC")
START_EPOCH=$(date -u +%s)
echo "iter,start_epoch,end_epoch,exit_code" > "$GT_CSV"
chown "$RUN_USER:$RUN_USER" "$GT_CSV"

echo "[*] Mulai OVAT scenario=${SCENARIO} -> ${TARGET_HOST}:${TARGET_PORT} (N=${COUNT})"
echo "[*] Folder sesi : $RUN_DIR"
echo "[*] Offset awal : line $START_LINES (epoch $START_EPOCH)"

ok_count=0
for i in $(seq 1 "$COUNT"); do
  iter_log="$LOG_DIR/iter_$(printf '%02d' "$i").log"
  iter_start=$(date -u +%s)
  rc=0

  # Jalankan klien OVAT sebagai RUN_USER agar konsisten dengan arsip sesi
  runuser -u "$RUN_USER" -- "$PYTHON_BIN" "$CLIENT_SCRIPT" \
    --scenario "$SCENARIO" \
    --host "$TARGET_HOST" \
    --port "$TARGET_PORT" \
    >"$iter_log" 2>&1 || rc=$?

  iter_end=$(date -u +%s)
  echo "${i},${iter_start},${iter_end},${rc}" >> "$GT_CSV"

  if [ "$rc" -eq 0 ]; then
    ok_count=$((ok_count + 1))
  fi
  printf "\r[*] Progress OVAT (%s): %02d/%02d (ok=%d, last_rc=%d)" "$SCENARIO" "$i" "$COUNT" "$ok_count" "$rc"
  sleep "$DELAY"
done
echo ""

sleep 4
END_EPOCH=$(date -u +%s)

TOTAL_LINES=$(sudo wc -l < "$EVE_SRC")
if [ "$TOTAL_LINES" -ge "$START_LINES" ]; then
  sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$SNAP_EVE"
else
  sudo cp "$EVE_SRC" "$SNAP_EVE"
fi
chown "$RUN_USER:$RUN_USER" "$SNAP_EVE"

cat << MANIFEST > "$MANIFEST_JSON"
{
  "experiment": "ovat",
  "scenario": "$SCENARIO",
  "target_host": "$TARGET_HOST",
  "target_port": $TARGET_PORT,
  "count_requested": $COUNT,
  "ok_count": $ok_count,
  "delay_seconds": $DELAY,
  "start_epoch_utc": $START_EPOCH,
  "end_epoch_utc": $END_EPOCH,
  "eve_start_line": $START_LINES,
  "eve_end_line": $TOTAL_LINES,
  "snapshot_eve": "$SNAP_EVE",
  "ground_truth_csv": "$GT_CSV"
}
MANIFEST
chown "$RUN_USER:$RUN_USER" "$MANIFEST_JSON"

"$PYTHON_BIN" - "$SNAP_EVE" "$METRICS_JSON" << 'PY'
import json
import sys
from collections import Counter

snap_path, out_path = sys.argv[1], sys.argv[2]
raw_events = 0
raw_tls = []

with open(snap_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        raw_events += 1
        try:
            d = json.loads(line)
        except Exception:
            continue
        if d.get("event_type") == "tls" and d.get("dest_port") == 8443:
            tls = d.get("tls", {})
            ja3_obj = tls.get("ja3")
            ja3 = ja3_obj.get("hash") if isinstance(ja3_obj, dict) else ja3_obj
            raw_tls.append({
                "timestamp": d.get("timestamp"),
                "flow_id": d.get("flow_id"),
                "src_port": d.get("src_port"),
                "ja3": ja3,
                "ja4": tls.get("ja4"),
            })

seen_ports = set()
dedup = []
for row in raw_tls:
    sp = row.get("src_port")
    if sp in seen_ports:
        continue
    seen_ports.add(sp)
    dedup.append(row)

def calc_metrics(values):
    n = len(values)
    if n == 0:
        return {"n": 0, "baseline": None, "stability_pct": 0.0, "drift_pct": 0.0, "diversity_v": 0, "counts": {}}
    base = values[0]
    same = sum(1 for v in values if v == base)
    stability = (same / n) * 100.0
    return {
        "n": n,
        "baseline": base,
        "stability_pct": round(stability, 2),
        "drift_pct": round(100.0 - stability, 2),
        "diversity_v": len(set(values)),
        "counts": dict(Counter(values)),
    }

ja3_vals = [r["ja3"] for r in dedup if r.get("ja3")]
ja4_vals = [r["ja4"] for r in dedup if r.get("ja4")]

metrics = {
    "raw_events_count": raw_events,
    "eve_tls_raw_count": len(raw_tls),
    "dedup_src_port_count": len(dedup),
    "ja3": calc_metrics(ja3_vals),
    "ja4": calc_metrics(ja4_vals),
}

with open(out_path, "w", encoding="utf-8") as out:
    json.dump(metrics, out, indent=2)

print(f"[+] Raw events     : {raw_events}")
print(f"[+] Raw TLS (8443) : {len(raw_tls)}")
print(f"[+] Dedup src_port : {len(dedup)}")
print(f"[+] JA3 metrics    : {json.dumps(metrics['ja3'])}")
print(f"[+] JA4 metrics    : {json.dumps(metrics['ja4'])}")
PY
chown "$RUN_USER:$RUN_USER" "$METRICS_JSON"

echo "[*] Selesai. Snapshot tersimpan di: $SNAP_EVE"
