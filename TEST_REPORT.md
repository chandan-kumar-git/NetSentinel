# NetSentinel AI — Test report

Environment: Python 3.12, scikit-learn 1.8, Chromium (headless) via Playwright. **FastAPI, pydantic, httpx and Scapy were not installable there**, which limits what could be verified (see "Not tested").
Nothing below is marked PASS unless it ran and passed.

## 1. Python unit/integration tests — `python -m unittest discover -s tests -t .`
| Module | Tests | Result |
|---|---|---|
| test_data_engine (cleaning, mapping, leakage-free split, determinism) | 5 | PASS |
| test_model_engine (training, measured metrics, 4 attack classes, unseen-class anomaly, thresholds, families, reproducibility) | 7 | PASS |
| test_inspection_core (policy table, behaviour-first order, validation override, no auto-malicious, malformed, duplicates, streaming, signatures, intel) | 14 | PASS |
| test_payload_validator (valid/tampered/unavailable/inconclusive/oversize/no secret leak) | 6 | PASS |
| test_pcap_analyzer (PCAP, PCAPNG, truncated, garbage, non-IP, cancel, guard integration) | 7 | PASS |
| test_packet_guard (12 faults each caught by the right rule, clean packets pass, modes) | 6 | PASS |
| test_capture_engine (unavailable reason, lifecycle, worker → pipeline, bounded queue) | 4 | PASS |
| test_url_analyzer (SSRF targets, invalid input, patterns, never "safe") | 4 | PASS |
| test_response_engine (modes, simulated vs real, enforcement gates, duplicates) | 4 | PASS |
| test_database (dedupe, pagination, injection, migration, retention, registry) | 5 | PASS |
| test_dataset_adapters (CICIDS2017/UNSW-NB15 **fixtures** that mimic official layouts, units, labels, mixed schema refused) | 5 | PASS |
| test_services (simulator labelling, PCAP/CSV jobs, evaluation maths, lab, settings, tokens) | 8 | PASS |
| test_api (FastAPI endpoints, auth, uploads, limits) | 7 | **SKIPPED** (FastAPI not installed) |
Total 82 tests: 75 PASS, 7 skipped, 0 FAIL.

## 2. Browser end-to-end — `node tests/ui_e2e.mjs` (real Chromium, real UI files, stand-in server `tests/ui_harness.py` calling the same services/pipeline/database)
42/42 PASS, 0 JavaScript errors: wrong-password rejection, login, KPI render from backend, first-run MODEL NOT TRAINED banner, simulator (synthetic-tagged attacks stored), mode badge, alerts, Live Capture source tags,
capture-start error with exact reason, Packet Guard lab (SQLi rejected, clean passes, pasted hex, malformed simulation), PCAP (generated sample, real file via chooser, garbage → parse error, wrong extension),
Predictions (URL analysis, private URL → HIGH RISK, empty URL error, compare all models), Settings (real metrics, threshold save/reset, training job, benchmark without data → exact error),
CSV (labeled evaluation + export, incompatible file rejected), the 7 add-on pages, simulator scenario, threat-intel add/remove, simulated quarantine, report download, guard-mode persistence, mobile width (390 px) without horizontal overflow, logout.

## 3. Not tested (so not claimed)
- `app.py` (FastAPI layer) was syntax-checked and written against the same `services.py` the harness uses, but **never executed**. First step on your machine: `python -m pytest tests` (the 7 API tests will then run).
- Live packet capture on a real interface (needs Scapy, privileges). The capture worker/pipeline path is tested with injected packet records; `scapy_to_record` and sniffing are not.
- Training on real CICIDS2017 / UNSW-NB15 files (not available offline). Adapters are tested on small fixtures only; **no benchmark accuracy is claimed anywhere**.
- Real enforcement (none implemented). Android/tablet layouts beyond one 390 px viewport check; visual comparison with a supplied screenshot (none was supplied; the original HTML's CSS and markup were reused).
- Metrics shown for the synthetic profile come from an easily separable generated dataset and demonstrate the workflow only.
