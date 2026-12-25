# User Manual

## 1. What APEX Protocol does
APEX Protocol watches network traffic, looks for attacks (SYN floods, port scans, traffic floods and unusual behaviour), explains what it found with a 0-100 risk score, quarantines the attacker, stores every incident in a database and shows everything on a live dashboard.

## 2. Requirements
* Python 3.10+ and Node.js 18+
* Optional for **live capture**: administrator/root rights, and Npcap (Windows) or libpcap (Linux). Without them the system automatically uses clearly-labelled **simulated traffic**.

## 3. Installation
```bash
pip install -r requirements.txt
cd frontend-next && npm install && cd ..
```
(Developers/testers also: `pip install -r requirements-dev.txt`.)

## 4. Starting and stopping
* Windows: double-click `start.bat`. Any OS: `python scripts/start_apex.py`.
* Dashboard: <http://localhost:3000> - API and docs: <http://localhost:8000/docs>
* Stop with Ctrl+C. Backend only: `uvicorn backend.main:app --host 127.0.0.1 --port 8000`.
* Settings are environment variables (see `.env.example`). Force simulated traffic with `APEX_TRAFFIC_MODE=synthetic`.

## 5. Using the dashboard
| Area | What it shows |
|---|---|
| Header | Connection state, traffic mode (LIVE or SIMULATED), buttons to inject test attacks and flush quarantines |
| Left KPIs / centre 3D core / right Gaussian curve | Packet rate versus the learned baseline; the Z-score places the current rate on the bell curve |
| **Threat Analysis** | Current risk /100; the last incident with attack type, confidence, plain-language reason and recommended/taken action; score of each engine (statistical and Isolation Forest, with learning progress) |
| **Attack History** | Incidents stored in the SQLite database. Click a row to read the full reason. Survives refresh and restart |
| Quarantine table | Hosts currently blocked, time left, release button |
| Packet feed | Recent packets (ALLOW / DROP filters) |

**Risk score:** below 40 = normal; 40-69 = alert (investigate); 70-100 = critical (quarantine if one source clearly causes it). **Confidence** is higher when both the rules and the ML model agree.

**First minute:** the Z-score baseline needs ~10 s and the ML model ~60 s of normal traffic. Rule-based detection works immediately; confidence is lower until the model is trained.

## 6. Real firewall mode (optional - read the warnings)
OFF by default. Application quarantine is always on and can never lock you out.

1. **Dry-run first (safe, works anywhere):** `APEX_REAL_FIREWALL=1 APEX_FIREWALL_DRY_RUN=1`. Trigger an attack; an amber panel shows the exact command that *would* run. Type the IP to confirm - nothing is executed.
2. **Armed (use a virtual machine):** run with administrator/root rights and `APEX_REAL_FIREWALL=1`. For a lab where the attacker is on a private network (e.g. VirtualBox host-only), also set `APEX_LAB_NETWORKS=192.168.56.0/24`.
3. A rule is created only after you type the IP in the panel. The system refuses (and tells you why) if the target is whitelisted, your own address or gateway, loopback, a private address outside the lab range, if traffic is simulated, if you are not admin, or if 20 rules already exist.
4. Rules expire with the quarantine TTL (default 5 min), are removed when you release/flush and when the program exits. To inspect manually: `sudo iptables -L INPUT -n --line-numbers | grep APEX` (Linux) or `netsh advfirewall firewall show rule name=all | findstr APEX` (Windows).

## 7. Whitelist
Private ranges, localhost, your own addresses and the gateway are always protected. Add your own trusted hosts:
`curl -X POST localhost:8000/api/whitelist -H "content-type: application/json" -d "{\"entry\":\"203.0.113.5\",\"note\":\"my server\"}"`. Whitelisted hosts still raise alerts but are never blocked.

## 8. Viewing stored history
`sqlite3 data/apex.db "select * from security_events order by id desc limit 10;"`, any SQLite browser, or `GET /api/events`.

## 9. Running the tests
`python -m pytest tests -v` (about 1 minute) then `python scripts/generate_test_report.py` to refresh `docs/TEST_REPORT.md`. Quality figures: `python scripts/evaluate_model.py`.

## 10. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| Dashboard says DISCONNECTED | Backend not running on port 8000 |
| Mode says SIMULATED but you wanted live | Need admin rights + Npcap/libpcap; check the backend log |
| ML badge stays at "learning" | Needs ~300 busy windows (≈ 60 s); with very quiet traffic it takes longer |
| Attacker not blocked | It is probably whitelisted (private address) - history shows `ALERT_ONLY_WHITELISTED` |
| "OS_REFUSED" in the quarantine table | Read the detail text: it names the failed safety check |
| `npm run build` fails offline | The layout downloads Google Fonts; build once with internet |
