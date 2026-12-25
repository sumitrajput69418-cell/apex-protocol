# Data Dictionary

## 1. Database tables (SQLite, `data/apex.db`)

### security_events – one row per alert or quarantine decision
| Column | Type | Constraints | Description |
|---|---|---|---|
| id | INTEGER | PK, autoincrement | Event number |
| timestamp | REAL | NOT NULL | Unix time of detection |
| iso_time | TEXT | NOT NULL | UTC time, `YYYY-MM-DDTHH:MM:SSZ` |
| source_ip | TEXT | nullable | Attacking host; NULL if no single source dominates |
| attack_type | TEXT | NOT NULL | `SYN_FLOOD`, `PORT_SCAN`, `VOLUMETRIC_DOS`, `ANOMALOUS_BEHAVIOUR` |
| attack_label | TEXT | NOT NULL | Human-readable name |
| risk_score | INTEGER | 0–100 (CHECK) | Fused risk |
| severity | TEXT | NOT NULL | `nominal` (<40), `warning` (40–69), `critical` (≥70) |
| confidence | INTEGER | 0–100 (CHECK) | Confidence in the classification, % |
| reason | TEXT | NOT NULL | Plain-language explanation |
| recommended_action | TEXT | NOT NULL | `ALERT`, `QUARANTINE`, `ALERT_ONLY_WHITELISTED` |
| action_taken | TEXT | NOT NULL | `ALERT`, `QUARANTINED`, `QUARANTINED_OS_PENDING`, `ALERT_ONLY_WHITELISTED` |
| stat_score | REAL | 0–1 | Statistical-engine score |
| ml_score | REAL | 0–1 | Isolation-Forest score (calibrated) |
| z_score | REAL | | Z-score of packets/second |
| pps | REAL | | Packets per second in the window |
| syn_ratio | REAL | 0–1 | Share of pure SYN packets |
| port_entropy | REAL | bits | Shannon entropy of destination ports |
| packet_count | INTEGER | | Packets in the window |
| traffic_mode | TEXT | | `live` or `synthetic` (simulated) |

### firewall_actions – audit trail
| Column | Type | Description |
|---|---|---|
| id | INTEGER PK | |
| event_id | INTEGER FK → security_events.id (ON DELETE SET NULL) | Event that caused the action (NULL for manual actions) |
| timestamp, iso_time | REAL, TEXT | When |
| ip | TEXT | Target host |
| action | TEXT | `QUARANTINE`, `RELEASE`, `OS_PENDING`, `OS_APPLIED`, `OS_REMOVED`, `OS_REJECTED`, `OS_REFUSED`, `OS_FAILED` |
| scope | TEXT | `APPLICATION` or `OS_FIREWALL` |
| actor | TEXT | `AUTO` or `MANUAL` |
| rule_id | TEXT | `APEX-<unix time>-<ip>`; also the iptables comment / netsh rule name |
| ttl | INTEGER | Seconds the rule lives |
| detail | TEXT | Command, reason or error text |

### whitelist
| Column | Type | Description |
|---|---|---|
| id | INTEGER PK | |
| entry | TEXT UNIQUE | IP address or CIDR network that must never be blocked |
| note | TEXT | Free text |
| added_at | REAL | Unix time |

### traffic_snapshots – history for charts (one row / 10 s, capped at 20,000 rows)
`id`, `timestamp`, `pps`, `z_score`, `syn_ratio`, `port_entropy`, `ml_score`, `risk_score`.

## 2. Features (per 200 ms window) – `engine/features.py`
| Feature | Meaning | Normal value |
|---|---|---|
| pps | packets per second | ≈ 30 |
| delta_t_ms | mean time between packets | tens of ms |
| syn_ratio | pure-SYN packets / TCP packets | ≈ 0.05 |
| port_entropy | Shannon entropy of destination ports, H = −Σ p·log₂p | < 2.5 bits |
| packet_count | packets in window | 3–14 |
| unique_sources | distinct source IPs | 3–10 |
| top_talker_share | share of packets from busiest source | 0.2–0.4 |
| avg_packet_size | bytes | 300–900 |
| unique_dst_ports | distinct destination ports | 1–6 |
| talker_* | the same measures for the busiest source only (used for attribution) | – |

The first nine are the exact vector given to the Isolation Forest.

## 3. Configuration (environment variables)
See `.env.example`. Defaults are the safe choice: simulated/auto traffic, real firewall **off**.

## 4. REST API summary
| Method & path | Purpose |
|---|---|
| GET `/api/health` | Status, mode, counters |
| GET `/api/events?limit&offset&attack_type&severity&source_ip&since` | Attack history |
| GET `/api/events/{id}`, `/api/events/stats` | One event; aggregate statistics |
| GET `/api/threat/current`, `/api/ml/status`, `/api/snapshots` | Live threat, model state, history |
| GET `/api/firewall/status`, `/api/firewall/actions` | Firewall mode, quarantines, pending OS requests, audit trail |
| POST `/api/firewall/ban`, `/unban`, `/flush` | Manual control |
| POST `/api/firewall/os/confirm` `{token, confirm_ip}`, `/os/reject` `{token}` | Real-firewall approval |
| GET/POST/DELETE `/api/whitelist` | Manage trusted hosts |
| POST `/api/simulate/{syn_flood,port_scan,burst}` | Inject clearly-labelled simulated attacks |
| WS `/ws/telemetry` | 5 Hz stream of the same data |
