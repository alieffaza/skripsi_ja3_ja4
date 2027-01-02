#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="https://localhost:8443/"
EVE_SRC="/var/log/suricata/eve.json"
PYTHON_BIN="/home/za/skripsi/skipsi-venv/bin/python3"
OUT_DIR="/home/za/skripsi/runs/browser"
RUN_USER="${SUDO_USER:-za}"

TS=$(date -u +"%Y%m%dT%H%M%SZ")
RUN_DIR="$OUT_DIR/firefox_smoke_${TS}"
mkdir -p "$RUN_DIR"
chown -R "$RUN_USER:$RUN_USER" "$RUN_DIR"

SNAP_EVE="$RUN_DIR/eve_firefox_smoke.json"
MANIFEST_JSON="$RUN_DIR/manifest_firefox_smoke.json"
LOG_FILE="$RUN_DIR/firefox_smoke.log"
PROF_DIR="$RUN_DIR/prof_firefox_smoke"
mkdir -p "$PROF_DIR"
chown -R "$RUN_USER:$RUN_USER" "$PROF_DIR"
trap 'rm -rf "$PROF_DIR"' EXIT

START_LINES=$(sudo wc -l < "$EVE_SRC")
START_EPOCH=$(date -u +%s)
START_ISO=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

echo "[*] Smoke test Firefox -> $TARGET_URL (start_utc=$START_ISO, epoch=$START_EPOCH)"
echo "[*] Folder sesi        : $RUN_DIR"

rc=0
runuser -u "$RUN_USER" -- timeout 10 firefox \
  --headless \
  --profile "$PROF_DIR" \
  "$TARGET_URL" >"$LOG_FILE" 2>&1 || rc=$?

END_EPOCH=$(date -u +%s)
sleep 4

TOTAL_LINES=$(sudo wc -l < "$EVE_SRC")
if [ "$TOTAL_LINES" -ge "$START_LINES" ]; then
  sudo tail -n +"$((START_LINES + 1))" "$EVE_SRC" > "$SNAP_EVE"
else
  sudo cp "$EVE_SRC" "$SNAP_EVE"
fi
chown "$RUN_USER:$RUN_USER" "$SNAP_EVE" "$LOG_FILE"

cat << MANIFEST > "$MANIFEST_JSON"
{
  "browser": "firefox",
  "mode": "smoke_single_run",
  "target_url": "$TARGET_URL",
  "exit_code": $rc,
  "start_epoch_utc": $START_EPOCH,
  "end_epoch_utc": $END_EPOCH,
  "eve_start_line": $START_LINES,
  "eve_end_line": $TOTAL_LINES,
  "snapshot_eve": "$SNAP_EVE"
}
MANIFEST
chown "$RUN_USER:$RUN_USER" "$MANIFEST_JSON"

echo "[*] Exit code Firefox: $rc"
"$PYTHON_BIN" - "$SNAP_EVE" << 'PY'
import json, sys

snap_path = sys.argv[1]
rows = []
with open(snap_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        if d.get("event_type") == "tls" and d.get("dest_port") == 8443:
            tls = d.get("tls", {})
            ja3_obj = tls.get("ja3")
            ja3_hash = ja3_obj.get("hash") if isinstance(ja3_obj, dict) else ja3_obj
            rows.append((
                d.get("timestamp", ""),
                f"{d.get('src_port')}->{d.get('dest_port')}",
                ja3_hash,
                tls.get("ja4"),
                tls.get("version"),
                ",".join(tls.get("client_alpns") or []),
            ))

print(f"Total entri TLS: {len(rows)}")
print(f"{'TIMESTAMP':<32} {'PORT':<14} {'JA3':<34} {'JA4'}")
print("-" * 120)
for ts_raw, ports, ja3_hash, ja4, ver, alpn in rows:
    print(f"{ts_raw:<32} {ports:<14} {str(ja3_hash):<34} {ja4}  ({ver}, alpn={alpn})")
PY
