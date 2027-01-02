import json
import sys
from collections import Counter

path = sys.argv[1]
rows = []
with open(path, encoding="utf-8") as f:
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
            ja3 = ja3_obj.get("hash") if isinstance(ja3_obj, dict) else ja3_obj
            rows.append((d.get("src_port"), ja3, tls.get("ja4")))

dedup = {}
for sp, ja3, ja4 in rows:
    if sp not in dedup:
        dedup[sp] = (ja3, ja4)

vals = list(dedup.values())
print(f"Raw TLS (8443): {len(rows)} | Dedup src_port: {len(vals)}")
print("JA3 counts:", dict(Counter(v[0] for v in vals)))
print("JA4 counts:", dict(Counter(v[1] for v in vals)))
