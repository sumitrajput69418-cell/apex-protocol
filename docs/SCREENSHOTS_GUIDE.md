# Screenshots Checklist

Screenshots must be taken from **your own running system** (they show your machine, time and data, which is what examiners expect). Follow this list; each takes a few seconds. Use the figure names below in your report.

Start the system first: `python scripts/start_apex.py` (or `start.bat`), open <http://localhost:3000>, wait ~60 s so the ML badge changes from "learning" to a score.

| Fig. | What to capture | How to produce it |
|---|---|---|
| S1 | Dashboard, normal traffic, risk ≈ 0 | Just wait; no clicks |
| S2 | ML learning progress → trained | Threat Analysis panel, first minute vs. after 60 s |
| S3 | SYN-flood detected: Threat Analysis panel showing risk, type, confidence, reason, recommended action | Click **SYN FLOOD** in the header |
| S4 | Port-scan detected | Click **PORT SCAN** |
| S5 | Quarantine table with active bans and TTL countdown | After S3/S4 |
| S6 | Attack History table with an expanded row (reason visible) | Click a row in "Attack History" |
| S7 | Whitelisted host: alert but no ban | Terminal: `curl -X POST localhost:8000/api/simulate/syn_flood -H "content-type: application/json" -d "{\"ip\":\"192.168.1.77\"}"`, then screenshot the history row `ALERT_ONLY_WHITELISTED` |
| S8 | Database contents | `sqlite3 data/apex.db "select id,iso_time,source_ip,attack_type,risk_score,confidence,action_taken from security_events;"` (or DB Browser for SQLite, tab *security_events*) |
| S9 | API documentation page | <http://localhost:8000/docs> |
| S10 | Test run: all green | `python -m pytest tests -v` |
| S11 | Test report file | open `docs/TEST_REPORT.md` |
| S12 | Real-firewall approval panel in **dry-run** | Start with `APEX_REAL_FIREWALL=1 APEX_FIREWALL_DRY_RUN=1`, click SYN FLOOD; the amber panel shows the command and the confirm box |
| S13 | Evaluation table | `python scripts/evaluate_model.py` |

Tip: crop to the relevant panel, keep the system clock visible in at least one image, and label each figure in the report.
