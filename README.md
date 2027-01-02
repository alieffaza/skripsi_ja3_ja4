# Repositori Eksperimen Skripsi — Analisis Stabilitas & Sensitivitas JA3 dan JA4

**Host Pengujian:** `za-thinkpad` (Linux Mint 22.3, User: `za`)  
**Target Server Lokal:** Nginx `1.24.0` (`127.0.0.1:8443`, antarmuka loopback `lo`)  
**Sensor Pasif:** Suricata `8.0.9 RELEASE` (`/var/log/suricata/eve.json`, `ja3-fingerprints` & `ja4-fingerprints` aktif)  
**Repositori:** `https://github.com/alieffaza/skripsi_ja3_ja4`

Dokumen ini menjelaskan struktur lengkap direktori `/home/za/skripsi` berdasarkan isi aktual di disk.

---

## Ringkasan Ukuran Direktori

| Path | Ukuran | Ikut di-push ke Git? | Keterangan Singkat |
| :--- | :---: | :---: | :--- |
| `backups/` | 16 KB | Ya | Cadangan pra-rerun Fase 1 beserta checksum SHA-256 |
| `picture/` | 5,5 MB | Ya | Tangkapan layar dokumentasi setup, pengujian browser, dan OVAT |
| `proof_lo.pcap` | 4,0 KB | Ya | Capture PCAP bukti loopback tingkat root |
| `reports/` | 408 KB | Ya | Ringkasan CSV, grafik perbandingan (PDF/PNG), dan laporan Markdown |
| `runs/` | 16 MB | Ya | Data mentah hasil eksperimen (PCAP, `eve_*.json`, CSV ground truth, manifest JSON) |
| `scripts/` | 84 KB | Ya | Seluruh skrip Python dan Shell untuk generator, orkestrasi, verifikasi, dan plot |
| `skipsi-venv/` | 305 MB | **Tidak** (`.gitignore`) | Virtual environment Python `3.12.3` lokal |

---

## Penjelasan Detail Setiap Folder & Berkas

### 1. `backups/`
Cadangan sebelum pengulangan eksperimen agar artefak awal tetap dapat diaudit:
- `fase1_pre_rerun_20261226T193215Z/`
  - `proof_lo.pcap` — salinan PCAP bukti loopback sebelum rerun.
  - `SHA256SUMS.txt` — daftar checksum integritas berkas cadangan.

### 2. `picture/`
Dokumentasi visual (*screenshot*) seluruh tahapan eksperimen:
- `testing-browser/`
  - `chrome/` — dokumentasi pengujian menggunakan browser Chrome.
  - `firefox /` — dokumentasi pengujian menggunakan browser Firefox.
  - `setup/` — dokumentasi konfigurasi awal pengujian browser.
- `testing-ovat_baseline-cipherOrder/` — 22 screenshot proses setup Nginx, aktivasi Suricata, konfigurasi TLS, verifikasi *smoke test*, dan pengujian *baseline* / `cipher_order`.
- `testing-ovat_greese-extension-signature-algorithm/`
  - `greese/` — dokumentasi pengujian skenario `grease`.
  - `extension_order/` — dokumentasi pengujian skenario `extension_order`.
  - `signature-algorithm/` — dokumentasi pengujian skenario `sigalg_order`.

### 3. `reports/`
Keluaran analisis akhir, grafik, dan laporan naratif:
- `laporan_eksekusi_ovat_3_skenario.md` — laporan lengkap berisi seluruh perintah, output terminal verbatim, hasil `tshark`, hasil `eve.json`, dan pembahasan 3 skenario OVAT terbaru (`grease`, `extension_order`, `sigalg_order`).
- `ovat_3_scenarios_summary.csv` — tabel ringkasan metrik (`gt_success`, `raw_tls_events`, `matched_unique_ports`, `ja3_dominant`, `S/D/V`, `ja4_dominant`, `S/D/V`) untuk 3 skenario OVAT berbasis `raw_tls_ovat.py`.
- `ovat_50_summary.csv` — ringkasan gabungan eksperimen OVAT `N=50` sebelumnya (5 skenario).
- `summary_baseline_50.csv`, `summary_cipher_order_50.csv`, `summary_extension_order_50.csv`, `summary_grease_50.csv`, `summary_sigalg_order_50.csv` — ringkasan per skenario dari eksperimen sebelumnya.
- `figures/`
  - `ovat_50_sdv_comparison.pdf` & `ovat_50_sdv_comparison.png` — visualisasi perbandingan metrik stabilitas (`S`), *drift* (`D`), dan diversitas (`V`).
- `browser/` — direktori laporan untuk pengujian browser.
- `archive/`
  - `ovat_50_summary_pre_hash_20261220.csv` — arsip ringkasan sebelum pembaruan format hash.

### 4. `runs/`
Seluruh artefak mentah hasil eksekusi pengujian:
- **Level root `runs/` (pengujian OVAT awal, 20 Desember 2026):**
  - `eve_baseline_50.json`, `eve_cipher_order_50.json`, `eve_extension_order_50.json`, `eve_grease_50.json`, `eve_sigalg_order_50.json`
  - `ground_truth_*_20261220T*.csv` — pencatatan `src_port`, status, dan timestamp tiap iterasi.
  - `manifest_*_20261220T*.json` — parameter eksperimen dan rentang waktu.
  - `versions_audit_20261226T193639Z.txt` — arsip audit versi perangkat lunak.
- **`runs/ovat_3_scenarios/` (pengujian OVAT terverifikasi wire-level, 2 Januari 2027):**
  - `grease_20270102T080017Z/` — *smoke* (`N=3`) dan *batch* (`N=50`) untuk penyisipan GREASE (RFC 8701: `0x0a0a`, `0x1a1a`, `0x2a2a`, `0x3a3a`, `0x4a4a`).
  - `extension_order_20270102T082910Z/` — *smoke* (`N=3`) dan *batch* (`N=50`) untuk pembalikan urutan 7 ekstensi (`51,45,43,16,13,10,0`).
  - `sigalg_order_20270102T091236Z/` — *smoke* (`N=3`) dan *batch* (`N=50`) untuk pembalikan urutan `signature_algorithms`.
- **`runs/browser/`** — capture PCAP dan direktori hasil *smoke test* serta *batch* `N=50` untuk Chrome dan Firefox (`2026-12-26`).
- **`runs/archive/`** — artefak run lama / karantina (`eve_baseline_3100_quarantine.json`, `eve_baseline_smoke.json`, `proof_lo_full_5580frames_20261220.pcap`, beserta `ground_truth` dan `manifest` terdahulu).

### 5. `scripts/`
Seluruh skrip pengujian, pemrosesan log, verifikasi, dan visualisasi:
- **Generator ClientHello / OVAT:**
  - `raw_tls_ovat.py` — generator `ClientHello` mentah TLS 1.3 (RFC 8446 §9.2) berbasis `socket` + `struct` untuk 3 skenario OVAT (`grease`, `extension_order`, `sigalg_order`) dengan **7 ekstensi non-GREASE termasuk ALPN, tanpa `session_ticket`, `status_request`, dan `pre_shared_key`**.
  - `generate_scenarios_cat.py` — generator skenario eksperimen.
  - `ovat_grease_client.py` & `run_ovat_grease.sh` — skrip klien/runner eksperimen `grease`.
  - `wire_ovat_scapy.py` — skrip pengujian berbasis Scapy.
- **Pengujian Browser:**
  - `smoke_chrome.sh`, `run_chrome_50.sh` — skrip *smoke test* dan *batch* `N=50` untuk Chrome.
  - `smoke_firefox.sh`, `run_firefox_50.sh` — skrip *smoke test* dan *batch* `N=50` untuk Firefox.
- **Verifikasi, Filter, Ringkasan, & Visualisasi:**
  - `filter_grease_eve.py` — penyaring log `eve.json` untuk skenario `grease`.
  - `summarize_eve_8443.py` — peringkas event TLS port `8443` dari `eve.json`.
  - `verify_baseline_logs.py` — verifikator log pengujian *baseline*.
  - `verify_ovat.py` — verifikator hasil pengujian OVAT.
  - `plot_ovat_metrics.py` — pembuat grafik perbandingan metrik `S`, `D`, `V` di `reports/figures/`.

### 6. `proof_lo.pcap`
Berkas PCAP kecil (`4,0 KB`) di direktori root sebagai bukti capture antarmuka loopback `lo`.

### 7. `skipsi-venv/` *(tidak di-push)*
Virtual environment Python `3.12.3` berisi paket lokal (`cryptography 43.0.3`, `matplotlib 3.11.2`, `numpy 2.5.5`, `pandas 3.1.2`, `scapy 2.8.0`). Diabaikan oleh Git melalui `.gitignore` agar ukuran repositori tetap ringan.

---

## Ringkasan Hasil Utama (OVAT 3 Skenario Terverifikasi Wire-Level)

| Skenario | Wire-Level (`tshark`) | Dampak JA3 | Dampak JA4 |
| :--- | :--- | :--- | :--- |
| `grease` | `50/50` (`10×` tiap `0x0a0a`..`0x4a4a`) | Tetap (`0a4641b9...`, invarian) | Tetap (`t13d0507h1_e133e205ac38_f0ee75b7fc8c`, invarian) |
| `extension_order` | `50/50` (`51,45,43,16,13,10,0`) | **Berubah** (`f783507e...`, sensitif) | Tetap (`t13d0507h1_e133e205ac38_f0ee75b7fc8c`, invarian) |
| `sigalg_order` | `50/50` (`0x0601,...,0x0403`) | Tetap (`0a4641b9...`, invarian) | **Berubah di `JA4_c`** (`..._a4d45a5fbff8`, sensitif) |

Detail lengkap perintah, output, dan pembahasan tersedia di [`reports/laporan_eksekusi_ovat_3_skenario.md`](reports/laporan_eksekusi_ovat_3_skenario.md).
