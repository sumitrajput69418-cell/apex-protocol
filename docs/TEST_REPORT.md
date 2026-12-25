# Test Report

Generated: 2026-10-13 05:17  |  Python 3.12.3  |  Linux 6.18.44-fc-v114  |  pytest

## Summary

| Test cases (TC IDs) | Executed checks (incl. parametrised) | Passed | Failed | Total run time |
|---|---|---|---|---|
| 50 | 59 | 59 | 0 | 65.8 s |

All detection tests use **simulated** traffic and a simulated clock (deterministic, seed-controlled). No test executes a real `iptables`/`netsh` command: the command runner is replaced by a recorder.

## Test cases

| ID | Category | What is verified (expected behaviour) | Result | Time |
|---------|----------|---------------------------------------------|-------|-------|
| TC01 | Detection | 30 simulated minutes (9,000 ticks) of normal traffic must create 0 events and 0 quarantines. | **PASS** | 30.37s |
| TC02.1 | Detection | Different random traffic (3 seeds x 10 simulated minutes) must also stay alert-free. | **PASS** | 9.00s |
| TC02.2 | Detection | Different random traffic (3 seeds x 10 simulated minutes) must also stay alert-free. | **PASS** | 9.09s |
| TC02.3 | Detection | Different random traffic (3 seeds x 10 simulated minutes) must also stay alert-free. | **PASS** | 9.19s |
| TC03 | Detection | A simulated SYN flood is classified SYN_FLOOD, scored >= 70, quarantined and stored in the database. | **PASS** | 2.96s |
| TC04 | Detection | Rule-based detection must work from the very first tick (no warm-up, ML untrained). | **PASS** | 0.00s |
| TC05 | Detection | A weaker 40-packet SYN flood must at least raise an alert. | **PASS** | 0.00s |
| TC06 | Detection | A port scan is made of SYN packets, but must be classified PORT_SCAN (regression for original misclassification). | **PASS** | 0.00s |
| TC07 | Detection | A modest 25-port scan must be detected (alert level at least). | **PASS** | 0.00s |
| TC08 | Detection | A 150-packet burst from one host: Z-score engine fires, classified VOLUMETRIC_DOS and quarantined. | **PASS** | 0.00s |
| TC09 | Detection | An attack from a private/whitelisted address is reported (ALERT_ONLY_WHITELISTED) and NOT blocked. | **PASS** | 0.00s |
| TC10 | Detection | A public IP added to the whitelist is never quarantined, even during a confirmed attack. | **PASS** | 0.00s |
| TC11 | Detection | 10 consecutive attack ticks from the same host = 1 event, TTL is not reset by every tick. | **PASS** | 0.01s |
| TC12 | Detection | Trained on normal windows only, the Isolation Forest scores SYN floods/scans >=0.5 and normal windows <0.5 (>= 99.5%). | **PASS** | 1.94s |
| TC13 | Detection | Before the model exists ml_score is 0 and rule-based detection is unaffected. | **PASS** | 0.00s |
| TC14 | Detection | Windows scored as threats are excluded from ML training data (prevents model poisoning). | **PASS** | 0.00s |
| TC15 | Detection | Risk score /100, attack type, reason, confidence and recommended action are always present and sane. | **PASS** | 0.00s |
| TC16 | Detection | Same SYN flood: confidence with a trained ML engine must exceed confidence from rules alone. | **PASS** | 2.02s |
| TC17 | Detection | Fusion cap: with no rule evidence, an ML score of 1.0 gives risk <= 65 -> alert only, never auto-block. | **PASS** | 0.00s |
| TC18.1 | Detection | Table-driven check of every branch of the classification decision tree. | **PASS** | 0.00s |
| TC18.2 | Detection | Table-driven check of every branch of the classification decision tree. | **PASS** | 0.00s |
| TC18.3 | Detection | Table-driven check of every branch of the classification decision tree. | **PASS** | 0.00s |
| TC18.4 | Detection | Table-driven check of every branch of the classification decision tree. | **PASS** | 0.00s |
| TC18.5 | Detection | Table-driven check of every branch of the classification decision tree. | **PASS** | 0.00s |
| TC19 | Detection | Z-score engine: no anomaly during warm-up, constant input never divides by zero, a spike exceeds 3 sigma. | **PASS** | 0.00s |
| TC20 | Detection | SYN-ACK is not counted as a SYN; port entropy, top talker and SYN ratio are computed correctly. | **PASS** | 0.00s |
| TC21 | Firewall | Localhost, RFC1918, link-local, multicast and garbage input are all protected by the safety rails. | **PASS** | 0.00s |
| TC22 | Firewall | A quarantine lasts exactly `ttl` seconds, then the host is released automatically. | **PASS** | 0.00s |
| TC23 | Firewall | Blocking an already blocked host keeps the original expiry and counts only one ban. | **PASS** | 0.00s |
| TC24 | Firewall | Manual release and flush remove quarantines. | **PASS** | 0.00s |
| TC25 | Firewall | A configured lab range can be blocked; other private ranges, loopback and custom whitelist stay protected. | **PASS** | 0.00s |
| TC26 | Firewall | Default constructor: quarantine works, mode is 'off', and no OS command is ever executed. | **PASS** | 0.00s |
| TC27 | Firewall | Quarantine only creates a PENDING request; nothing runs until the operator confirms with the typed IP. | **PASS** | 0.00s |
| TC28 | Firewall | Regression: iptables -D must repeat the comment match used by -I, otherwise the rule is never removed. | **PASS** | 0.00s |
| TC29 | Firewall | Rejecting keeps the app quarantine but never touches the OS; unanswered requests time out after 120 s. | **PASS** | 0.00s |
| TC30.1 | Firewall | Missing root, missing tool, simulated traffic or non-routable target -> refused, no command, app quarantine kept. | **PASS** | 0.00s |
| TC30.2 | Firewall | Missing root, missing tool, simulated traffic or non-routable target -> refused, no command, app quarantine kept. | **PASS** | 0.00s |
| TC30.3 | Firewall | Missing root, missing tool, simulated traffic or non-routable target -> refused, no command, app quarantine kept. | **PASS** | 0.00s |
| TC30.4 | Firewall | Missing root, missing tool, simulated traffic or non-routable target -> refused, no command, app quarantine kept. | **PASS** | 0.00s |
| TC31 | Firewall | Even with real mode armed, own address / gateway / private / loopback are refused at every layer. | **PASS** | 0.00s |
| TC32 | Firewall | Opt-in lab network: a private attacker VM can be OS-blocked, after confirmation, with the gateway still protected. | **PASS** | 0.00s |
| TC33 | Firewall | Dry-run: full flow incl. confirmation, but the command is only reported, never executed. | **PASS** | 0.00s |
| TC34 | Firewall | If iptables fails, the status is FAILED with the error text (original code silently ignored failures). | **PASS** | 0.00s |
| TC35 | Firewall | No OS rule may outlive the application: shutdown() and flush() delete everything they created. | **PASS** | 0.00s |
| TC36 | Firewall | At most max_os_rules rules exist; IPv6 targets use ip6tables. | **PASS** | 0.00s |
| TC37 | Database | An event written to SQLite is read back with all required security fields. | **PASS** | 0.00s |
| TC38 | Database | Events are returned newest-first, can be filtered by type/IP/severity, and aggregate statistics are correct. | **PASS** | 0.00s |
| TC39 | Database | The schema itself enforces risk_score 0-100 (CHECK constraint). | **PASS** | 0.00s |
| TC40 | Database | Events are persisted to a file and are still there after the database is closed and reopened. | **PASS** | 0.01s |
| TC41 | Database | An attack produces one security_event and linked firewall_actions rows (QUARANTINE, then RELEASE). | **PASS** | 0.01s |
| TC42 | Database | Whitelist entries are unique and restored at start-up; traffic snapshots never exceed the cap. | **PASS** | 0.00s |
| TC43 | API | Health endpoint reports synthetic mode and real firewall OFF by default. | **PASS** | 0.12s |
| TC44 | API | The event pushed over the WebSocket is identical to the row stored in the database and served by /api/events. | **PASS** | 0.19s |
| TC45 | API | Port scan injected through the API appears in history with risk, confidence, reason, action. | **PASS** | 0.19s |
| TC46 | API | Attack from a private address: event is ALERT_ONLY_WHITELISTED and /api/firewall/ban refuses it. | **PASS** | 0.20s |
| TC47 | API | Invalid IPs and out-of-range counts are rejected with 422. | **PASS** | 0.01s |
| TC48 | API | Whitelisting a quarantined host releases it; event filters return only matching rows. | **PASS** | 0.01s |
| TC49 | API | With real firewall mode off there is nothing to confirm: endpoint returns 409/404, never executes anything. | **PASS** | 0.00s |
| TC50 | API | A foreign web page cannot call the API from a browser (protects the firewall-confirmation endpoint). | **PASS** | 0.00s |

## Requirement coverage

| College requirement | Test cases |
|---|---|
| Normal traffic does not trigger unnecessary alerts | TC01, TC02 |
| Simulated SYN floods are detected | TC03, TC04, TC05, TC11 |
| Port scans are detected (and not mistaken for SYN floods) | TC06, TC07, TC18 |
| Volumetric attacks detected | TC08 |
| Whitelisted IPs are handled safely | TC09, TC10, TC21, TC25, TC31 |
| AI/ML engine works and cannot be poisoned | TC12, TC13, TC14, TC17 |
| Threat analysis output (risk, type, reason, confidence, action) | TC15, TC16 |
| Statistical engine and feature extraction are correct | TC19, TC20 |
| Database stores and returns events | TC37-TC42 |
| Real firewall is opt-in, confirmed, safe and reversible | TC26-TC36 |
| Dashboard alerts match backend events | TC44, TC45, TC46 |
| API validation and security (CORS) | TC47-TC50 |
