# Architecture

NetSentinel is organized as a streaming pipeline with five stages — Capture, Detection, Enrichment, Response, and Observability — connected by Apache Kafka as a decoupling bus. A sixth stage, BGP anomaly detection, is planned and shown with dashed arrows.

```mermaid
flowchart LR
    %% =================== CAPTURE ===================
    subgraph CAP["📡 Capture"]
        direction TB
        NIC[/"Live Traffic<br/>NIC / WSL2"/]
        SNIFF["Scapy<br/>Sniffer"]
        FE["Feature Extractor<br/>5-tuple · 10 features"]
        NIC --> SNIFF --> FE
    end

    %% =================== STREAMING ===================
    KAFKA[("Kafka<br/>network-flows")]
    FE -- "flow JSON" --> KAFKA

    %% =================== DETECTION ===================
    subgraph DET["🧠 Detection"]
        direction TB
        CONS["ML Consumer"]
        XGB["XGBoost<br/>(supervised)"]
        ISO["Isolation Forest<br/>(unsupervised)"]
        TIER{"Tier Logic"}
        CONS --> XGB --> TIER
        CONS --> ISO --> TIER
    end
    KAFKA -- "consume" --> CONS

    %% =================== ENRICHMENT ===================
    subgraph ENRICH["🔎 Enrichment"]
        direction TB
        ENR["SOAR Engine"]
        GEO[/"MaxMind<br/>GeoLite2"/]
        ABUSE[/"AbuseIPDB<br/>API"/]
        UP{"score ≥ 80?<br/>upgrade-only"}
        ENR <--> GEO
        ENR --> ABUSE --> UP
        UP -- "yes: W→C" --> ENR
        UP -- "no: keep" --> ENR
    end
    TIER -- "alert + tier" --> ENR

    %% =================== RESPONSE ===================
    subgraph RESP["⚙️ Response"]
        direction TB
        IPT["iptables DROP"]
        AUDIT[("audit.log")]
        ALERTS[("alerts.log")]
        INV[("investigate.log")]
        IPT --> AUDIT
    end
    ENR -- "CRITICAL" --> IPT
    ENR -- "WARNING" --> ALERTS
    ENR -- "INVESTIGATE" --> INV

    %% =================== OBSERVABILITY ===================
    subgraph OBS["📊 SOC Dashboard"]
        direction TB
        PT["Promtail"]
        LOKI[("Loki")]
        GRAF["Grafana<br/>rate · pie · world map"]
        PT --> LOKI --> GRAF
    end
    AUDIT --> PT
    ALERTS --> PT
    INV --> PT

    %% =================== BGP — PLANNED ===================
    subgraph BGP["🛰️ Phase 2 — BGP (planned)"]
        direction TB
        RV[/"RouteViews<br/>BGPstream"/]
        BGPM["bgp_monitor.py<br/>hijack · leak · withdrawal"]
        BGPK[("Kafka<br/>bgp-alerts")]
        RV -. "BGP updates" .-> BGPM -. "alert JSON" .-> BGPK
    end
    BGPK -. "future" .-> ENR

    classDef capture fill:#1e3a5f,stroke:#4a90e2,color:#fff
    classDef detection fill:#3d2c5f,stroke:#9b6dff,color:#fff
    classDef enrich fill:#5c2e1f,stroke:#e07b4a,color:#fff
    classDef response fill:#5c1f1f,stroke:#e04a4a,color:#fff
    classDef obs fill:#1f4d3d,stroke:#3fbf80,color:#fff
    classDef bgp fill:#3a3a3a,stroke:#888,color:#ddd,stroke-dasharray: 5 5
    classDef bus fill:#2a4a6a,stroke:#6ab0ff,color:#fff

    class NIC,SNIFF,FE capture
    class KAFKA bus
    class CONS,XGB,ISO,TIER detection
    class ENR,GEO,ABUSE,UP enrich
    class IPT,AUDIT,ALERTS,INV response
    class PT,LOKI,GRAF obs
    class RV,BGPM,BGPK bgp
```

## Data flow in plain English

1. **Capture** — Scapy reads packets off the network interface and hands them to a feature extractor that aggregates them into 5-tuple flows. A flow is exported when it sees a FIN/RST flag or after 10 seconds of idleness, whichever comes first. Ten flow statistics matching the CICIDS2017 schema are computed per export.
2. **Streaming** — Each exported flow becomes a JSON message published to the Kafka topic `network-flows`. Kafka decouples the producer from the consumer so either side can crash and recover independently.
3. **Detection** — A Python consumer subscribes to `network-flows` and runs two models in parallel on every flow. XGBoost was trained on CICIDS2017 to recognize known attack patterns; Isolation Forest was trained on benign-only traffic to flag statistical anomalies. The two outputs feed a tier-decision step that returns `CRITICAL` (both agree), `WARNING` (one flags), or `INVESTIGATE` (weak Isolation-Forest-only signal).
4. **Enrichment** — The SOAR engine adds geographic context from a local MaxMind GeoLite2 database (microsecond lookups, no network round-trip) and a community reputation score from the AbuseIPDB API. If AbuseIPDB returns ≥ 80, the SOAR upgrades a `WARNING` to `CRITICAL`. It never downgrades — missing reputation data is treated as unknown, not innocent.
5. **Response** — `CRITICAL` alerts trigger an `iptables` DROP rule and a structured entry in an immutable `audit.log`. `WARNING` and `INVESTIGATE` alerts are written to their own log files without firewall action.
6. **Observability** — Promtail tails the three log files and ships entries to Loki. Grafana queries Loki via LogQL and renders a SOC dashboard with an alert-rate timeseries, a tier distribution pie chart, a live log stream, and a world map of attack origins built from the GeoIP coordinates.

## Why Kafka in the middle

The capture path runs as root (raw socket access) and the ML path doesn't need to. Putting Kafka between them lets each side run with the privileges it needs, restart independently, and scale separately. It also gives the system a natural place to add new consumers (e.g., a long-term flow archiver, a second model variant for A/B testing) without touching the capture code.

## Why two models instead of one

XGBoost is excellent at detecting attack patterns it has seen during training. Isolation Forest is excellent at flagging things that don't look like normal traffic, even if it has never seen that specific attack. The combination catches both the known and the genuinely novel. The cost is a slightly higher false-positive rate when only one model fires — handled by routing those single-model alerts to a softer `WARNING` tier instead of auto-blocking.

## Why "Approach B" for AbuseIPDB

Asymmetric risk. A false negative (letting an attacker through) is worse than a false positive (blocking a benign IP). So reputation data can only make the system *more* cautious, never less. If both ML models agree something is critical, no AbuseIPDB lookup will override that — the absence of community reports is not evidence of innocence.
