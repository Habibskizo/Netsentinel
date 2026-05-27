# Docker stacks

Two independent Compose stacks:

- `kafka/` — Kafka + Zookeeper (Bitnami images). The streaming bus.
- `observability/` — Grafana + Loki + Promtail. The SOC dashboard.

Bring them up in this order:

```bash
cd docker/kafka          && docker compose up -d
cd ../observability      && docker compose up -d
```

The observability stack expects the three log files (`audit.log`, `alerts.log`, `investigate.log`) at the paths configured in `promtail-config.yml`. Update those paths to match your environment if you cloned the repo somewhere other than `~/ids-project/`.
