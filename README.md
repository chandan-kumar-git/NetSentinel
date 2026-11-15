# NetSentinel AI — AI-based network intrusion detection (B.Tech CSE project)

Your SOC interface (dark navy theme, sidebar, KPI cards, charts, topology, five-layer matrix, ML lab, incident view) is kept as designed. The in-browser simulator that used to produce
all numbers has been **removed**; every counter, table, chart, prediction and metric now comes from the Python backend, the SQLite database and the trained models.

```
Input → validation → Packet Guard (header / payload / tail) → flow features → behavioural ML → risk → conditional payload validation
      → threat-intel + signatures → decision → response policy → SQLite audit log → live dashboard (SSE)
```
Input sources are always tagged on every event: `LIVE_CAPTURE`, `PCAP_ANALYSIS`, `CSV_ANALYSIS`, `SYNTHETIC_SIMULATION`, `API_INPUT`. The header badge shows the current mode.

## Run it
```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                      # optional: set NETSENTINEL_ADMIN_PASSWORD
python model_engine.py --train --profile synthetic        # trains on SYNTHETIC data (demo workflow), saves models/synthetic/
uvicorn app:app --host 127.0.0.1 --port 8000
```
Open http://127.0.0.1:8000. Sign in as `admin`; if you did not set a password, the server prints a random one in its console at startup. API docs: `/docs`.
Without a trained model the dashboard says **MODEL NOT TRAINED** and stores events as `INSPECTION_UNAVAILABLE`. You can also train from **Settings**.

### Real datasets (not bundled; check licences)
1. Download from the official pages: CIC-IDS2017 https://www.unb.ca/cic/datasets/ids-2017.html and UNSW-NB15 https://research.unsw.edu.au/projects/unsw-nb15-dataset
2. Put the CSVs in `datasets/cicids2017/` and `datasets/unsw-nb15/` (one dataset per folder).
3. `python model_engine.py --train --profile cicids2017 --dataset datasets/cicids2017 --max-rows 300000` (same for `unsw-nb15`), or use Settings → Train.
Each dataset has its **own adapter** (`datasets/dataset_adapters.py`) with documented unit conversions and label taxonomy; schemas are never merged. Features a dataset lacks (e.g. UNSW has no ports/TCP flags) stay empty and are excluded from that profile's feature list. Preprocessing is fit on the training split only; SMOTE (optional) touches the training split only; a held-out test split is never used for model selection. Choose the active profile in Settings. Benchmark results do not automatically transfer to your network.

### Features and where to find them
| Area | UI page | Backend |
|---|---|---|
| Live capture (Scapy, explicit interface, start/pause/resume/stop, bounded queue) | Live Capture | `capture_engine.py` |
| PCAP / PCAPNG upload with progress, cancel, guard stats | Upload PCAP | `pcap_analyzer.py`, `services.run_pcap_job` |
| CSV upload (CICIDS2017 / UNSW-NB15 / generic), labeled evaluation vs prediction-only, export | Upload CSV | `datasets/dataset_adapters.py`, `services.run_csv_job` |
| URL analysis (static, SSRF-safe, never fetches) | Predictions | `url_analyzer.py` |
| Packet Guard + packet lab | Packet Guard | `packet_guard.py` |
| Model training, metrics, profile + algorithm selection, threshold | Settings, ML Model Laboratory | `model_engine.py` |
| Conditional payload validation (HMAC / syntax) | Five-Layer Defense | `payload_validator.py` |
| Threat intel, signatures, correlation | Threat Intelligence | `threat_intel.py` |
| Incidents, simulated quarantine registry | Incident Investigation | `database.py`, `response_engine.py` |
| Reports, CSV export, audit trail | Reports & Audit | `services.events_csv`, `/logs` |

## Decision policy
| Situation | Outcome |
|---|---|
| Input fails validation | `MALFORMED` (a parsing error, never "malicious") |
| No/failed model | `INSPECTION_UNAVAILABLE` |
| P(non-normal) below the uncertain band (½ threshold) and no signature | `NORMAL`, payload validation **not** invoked |
| Flagged/uncertain + authorized validation `VALID` | `VALIDATED_LEGITIMATE` (override recorded), unless behavioural evidence is very strong (P ≥ 0.80) → `SUSPICIOUS` |
| Flagged + `INVALID` | `MALICIOUS` only with strong evidence (P ≥ 0.80, a signature, or a *malicious* reputation record); else `SUSPICIOUS` |
| Flagged + `INCONCLUSIVE` | `REQUIRES_VALIDATION` |
| Flagged + `UNAVAILABLE` (flows carry no payload; encrypted) | `MALICIOUS` if strong, else `SUSPICIOUS` |
| Isolation Forest flags a pattern the classifier calls normal | category `anomaly` → `SUSPICIOUS` ("Unknown anomaly") |
| Uncertain band, not validated | `LOG_ONLY` |
| Signature rule matched | at least `SUSPICIOUS` |
`QUARANTINED` only comes from `SIMULATED_QUARANTINE` and is flagged `response_real=false`. `BEHAVIOR_TERMINATED` needs real enforcement. An "allow" reputation record is displayed but never suppresses an alert. There is **no** zero-false-positive guarantee. Model probability (uncalibrated) and risk score (severity-weighted) are different numbers and are labelled as such.

## Packet Guard: what "reject" means
NetSentinel is a **passive** monitor. A packet that fails a header/payload/tail check is *rejected from analysis* (it never becomes a flow and never reaches the models) and an alert is raised; nothing is dropped from any network. Real enforcement needs `NETSENTINEL_ENFORCEMENT_ENABLED=true`, mode `AUTHORIZED_ENFORCEMENT`, an enforcer function registered in `response_engine.ENFORCERS`, and manual confirmation. **No enforcer ships with this project.** Guard modes: reject, reject + block source 30 s, reject + halt capture, alert only, off.

## Capture permissions
Linux: root, or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))`. macOS: root. Windows: install Npcap, run an elevated terminal. Capture only networks you are authorized to monitor. Without Scapy/privileges the UI shows the exact reason; it never fakes a capture.

## Security
Login with signed expiring tokens (admin credentials from env), rate limiting, CORS allow-list, upload size/type limits, parameterized SQL, CSV-injection-safe exports, uploads deleted after analysis, URLs never fetched, no secrets or payload bytes logged or stored (only the first 256 bytes of a *rejected* packet are kept for forensics). Model files are joblib pickles: load only files you trained.

## Tests
```bash
python -m pytest tests            # or: python -m unittest discover -s tests -t .
node tests/ui_e2e.mjs http://127.0.0.1:8000   # browser test (Playwright + Chromium); needs a running server and NETSENTINEL_ADMIN_PASSWORD
```
`tests/ui_harness.py` is a Flask stand-in with the same routes, used only because FastAPI could not be installed in the environment where the tests were developed. See `TEST_REPORT.md` for exactly what was and was not tested.

## Known limitations / future scope
Flow-statistics detection only (encrypted payloads are never inspected); synthetic data is easily separable so its metrics demonstrate the workflow, not accuracy; IPv4-only Packet Guard (IPv6 flows are parsed for features but not guard-checked); no fragment reassembly; no external reputation feed is configured; CICIDS2017/UNSW-NB15 training was not executed in development (no data available). Future: IPv6 guard, TLS fingerprinting, an nftables/iptables enforcer, PostgreSQL, role-based users.
