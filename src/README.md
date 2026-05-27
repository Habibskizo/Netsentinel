# Source layout

- `capture/` — Scapy sniffer and feature extractors (offline + Kafka producer).
- `ml/` — Dual-model Kafka consumer (XGBoost + Isolation Forest, three-tier alerting).
- `soar/` — SOAR engine: GeoIP enrichment, AbuseIPDB reputation, iptables, audit log.
- `bgp/` — Phase 2: BGP anomaly detector (in progress).

See [`../docs/architecture.md`](../docs/architecture.md) for how these connect.
