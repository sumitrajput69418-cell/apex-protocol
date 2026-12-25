# APEX Protocol - AI-assisted Intrusion Prevention System

Detects suspicious network activity with **statistical analysis + an Isolation Forest ML model**, explains every alert (risk 0-100, attack type, reason, confidence, recommended action), responds with a **safe quarantine** and an **optional, confirmation-gated real firewall**, stores every incident in **SQLite**, and shows it live on a Next.js dashboard.

```
Network -> Capture (Scapy / simulated) -> Feature extraction
        -> Statistical engine (Z-score, SYN ratio, port entropy) --\
        -> ML engine (Isolation Forest) --------------------------- > Threat fusion -> Risk 0-100
        -> Classifier (decision tree) -> Alert | Response (quarantine / optional OS firewall)
        -> SQLite + event log -> REST + WebSocket -> Dashboard
```

## Quick start
```bash
pip install -r requirements.txt
cd frontend-next && npm install && cd ..
ī        # dashboard http://localhost:3000, API http://localhost:8000/docs
python -m pytest tests -v             # 59 automated checks (~1 min)
```
No admin rights? It automatically uses clearly-labelled **simulated** traffic. Real firewall blocking is **off** by default.

## Documentation (`docs/`)
| File | Content |
|---|---|
| `USER_MANUAL.md` | Install, run, dashboard guide, real-firewall lab procedure |
| `diagrams/*.png` (+ `.dot` sources) | Architecture, DFD 0 and 1, ERD, structure chart, decision tree, firewall safety flow |
| `DATA_DICTIONARY.md` | Tables, columns, features, API |
| `IO_EXAMPLES.md` | Real inputs and outputs for each scenario |
| `TEST_REPORT.md` | Test cases, results, requirement coverage |
| `EVALUATION.md` | Precision / recall / F1 of rules vs ML vs fused |
| `DEBUG_LOG.md` | 13 problems found, evidence, fixes, regression tests; known limitations |
| `SCREENSHOTS_GUIDE.md` | Which screenshots to take and how |
| `APEX_Project_Documentation.docx` | All of the above as one Word report |

Regenerate: `python scripts/generate_test_report.py`, `python scripts/evaluate_model.py`, `python scripts/generate_io_examples.py`, `python scripts/build_report.py`.

## Project layout
```
engine/   features.py  traffic_sim.py  sniffer.py  anomaly.py  ml.py  threat.py  firewall.py  database.py
backend/  runtime.py (orchestration)   main.py (REST + WebSocket)
frontend-next/  Next.js dashboard (new: ThreatAnalysisPanel, EventHistoryTable, FirewallApprovalPanel)
tests/    test_detection.py  test_firewall.py  test_database.py  test_api.py
scripts/  evaluate_model.py  generate_test_report.py  generate_io_examples.py  build_report.py  simulate_attack.py
```
