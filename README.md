# NetSentinel

**An AI-powered Network Intrusion Detection System with dual-model ML, automated SOAR response, and a live SOC dashboard.**

> Built as a hands-on learning project by a 3rd-year telecom engineering student in Morocco. This is a proof of concept, not a production system. Everything runs locally on Ubuntu 24.04 (WSL2) with Docker Compose.

---

## What it does

NetSentinel captures live network traffic, scores every flow with two machine learning models in parallel, enriches alerts with geographic and reputation context, and routes responses through a three-tier SOAR engine — all visualized on a real-time SOC dashboard.

- **Capture** — Scapy sniffer aggregates packets into 5-tuple flows and computes 10 statistical features matching the CICIDS2017 schema.
- **Streaming** — Flow JSON is published to Apache Kafka (`network-flows` topic) so the capture and detection pipelines stay decoupled.
- **Detection** — A Kafka consumer runs two models on every flow: XGBoost (supervised, trained on CICIDS2017) for known attack patterns, and Isolation Forest (unsupervised) for statistical anomalies.
- **Tier logic** — Both models flag → `CRITICAL`. One flags → `WARNING`. Weak Isolation-Forest-only signal → `INVESTIGATE`.
- **Enrichment** — MaxMind GeoLite2 adds country/city/coordinates from a local database. AbuseIPDB adds a community reputation score (0–100). Score ≥ 80 upgrades `WARNING` to `CRITICAL`. Critical alerts are never downgraded based on missing reputation data ("Approach B" — unknown ≠ innocent).
- **Response** — `CRITICAL` triggers an `iptables` DROP rule and an immutable append-only `audit.log` entry. `WARNING` writes to `alerts.log`. `INVESTIGATE` writes to `investigate.log` silently.
- **Observability** — Promtail tails the three log files and ships entries to Loki. Grafana renders an alert-rate timeseries, a tier distribution pie chart, a live log stream, and a world map of attack origins.

A BGP anomaly detection module (Phase 2) is in progress — see [Roadmap](#roadmap).

---

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full Mermaid diagram and data-flow description.

```
[Scapy Sniffer] → [Feature Extractor] → [Kafka: network-flows]
                                              ↓
                          [ML Consumer: XGBoost + Isolation Forest]
                                              ↓
                                    [Tier: CRITICAL / WARNING / INVESTIGATE]
                                              ↓
                  [SOAR: GeoIP + AbuseIPDB → iptables + audit.log]
                                              ↓
                          [Promtail → Loki → Grafana SOC Dashboard]
```

---

## Tech stack

| Layer | Tools |
|---|---|
| Capture | Scapy, custom 5-tuple flow extractor |
| Streaming | Apache Kafka (Bitnami image), Zookeeper |
| ML | XGBoost, Isolation Forest, scikit-learn, joblib |
| Data prep | PySpark on CICIDS2017 (~225k flows, time-ordered split) |
| Enrichment | MaxMind GeoLite2 (local `.mmdb`), AbuseIPDB API |
| Response | `iptables`, append-only audit log |
| Observability | Promtail, Loki, Grafana |
| Phase 2 | BGPstream (`libbgpstream` + `pybgpstream`), RouteViews live feed |

---

## Quick start

> Tested on Ubuntu 24.04 inside WSL2 with Docker Desktop running on Windows.

```bash
# 1. Clone
git clone https://github.com/<YHabibskizo>/netsentinel.git
cd netsentinel

# 2. Install Python deps (use --break-system-packages on Ubuntu 24.04 if needed)
pip install -r requirements.txt

# 3. Configure secrets
cp .env.example .env
# Edit .env and set ABUSEIPDB_API_KEY=<your key>

# 4. Download datasets and GeoIP DB (NOT redistributed in this repo)
#    - CICIDS2017: https://www.unb.ca/cic/datasets/ids-2017.html
#    - GeoLite2-City.mmdb: https://www.maxmind.com/ (free account)

# 5. Train the models from CICIDS2017
python scripts/train_models.py --data /path/to/cicids2017_clean.parquet

# 6. Bring up Kafka
cd docker/kafka && docker compose up -d && cd ../..

# 7. Bring up the observability stack
cd docker/observability && docker compose up -d && cd ../..

# 8. Start the pipeline (run each in its own terminal)
sudo python src/capture/feature_extractor_kafka.py   # producer
python src/ml/consumer_ml.py                          # consumer + SOAR

# 9. Open Grafana
# http://localhost:3000  (default admin / admin)
```

---

## Honest limitations

This project was built to learn, not to deploy. A few things you should know before reading the code:

- **CICIDS2017 is a lab dataset.** Reported F1 on the test split is near-perfect because the dataset is clean and balanced after preprocessing — this does not generalize to live internet traffic. A real deployment would need cross-dataset evaluation (e.g., CIC-IDS2018, UNSW-NB15) and adversarial robustness testing.
- **Only 10 flow features are used.** CICIDS2017 has 78 columns; I selected 10 that are stable to extract from live Scapy captures. Adding more features would likely improve detection.
- **No benchmarks claimed.** The capture path is single-threaded Python — it is not designed for high packet rates. If you need throughput numbers, measure them on your own hardware.
- **iptables blocking is local-only.** A real SOAR would coordinate with a firewall controller, an EDR, or a cloud security group. This project demonstrates the pattern, not the production integration.
- **No authentication on Kafka or Grafana.** Defaults only. Do not expose these ports outside localhost.
- **Single-host.** No HA, no clustering, no recovery story beyond "restart the script and the audit log replays the block list."

---

## What I learned

The interesting part of building this wasn't the happy path — it was the things that broke. Each step had a checkpoint where something failed in a way that taught me how the technology actually works under the hood. Those stories are documented in [`docs/CHALLENGES.md`](docs/CHALLENGES.md).

---

## Roadmap

- [x] Steps 1–15: capture, ML, SOAR, GeoIP, AbuseIPDB, dashboard
- [ ] Step 16 — **BGP anomaly detection** (in progress). Live RouteViews feed via BGPstream is wired up; detection logic for hijack / leak / withdrawal is written but not yet verified end-to-end. Will publish to a `bgp-alerts` Kafka topic and add a BGP panel to the Grafana dashboard.
- [ ] Step 17 — cross-dataset evaluation on CIC-IDS2018 to measure honest generalization gap.
- [ ] Step 18 — replay a known historical BGP incident (e.g., AS7007 1997, Pakistan Telecom 2008) through the detector using archived RIB dumps.

---

## Repository layout

```
netsentinel/
├── docker/
│   ├── kafka/                # Kafka + Zookeeper compose stack
│   └── observability/        # Grafana + Loki + Promtail compose stack
├── docs/
│   ├── architecture.md       # Mermaid diagram + data-flow description
│   └── CHALLENGES.md         # What broke at each step and how I fixed it
├── scripts/
│   └── train_models.py       # Regenerates XGBoost + Isolation Forest from CICIDS2017
├── src/
│   ├── capture/              # Scapy sniffer + feature extractor
│   ├── ml/                   # Dual-model Kafka consumer
│   ├── soar/                 # SOAR engine, GeoIP/AbuseIPDB, iptables, audit
│   └── bgp/                  # Phase 2 — BGP monitor (in progress)
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

---

## License

[MIT](LICENSE)

This repository does **not** include CICIDS2017, MaxMind GeoLite2, or any AbuseIPDB data — all three have licenses that forbid redistribution. Get them yourself from the linked sources.

---

## Contact

If you're working on network security, NIDS, or telco infrastructure and want to compare notes, find me on [LinkedIn](https://www.linkedin.com/in/elhabibelouajri1/) or open an issue.
