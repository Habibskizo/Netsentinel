#!/usr/bin/env python3
"""
NetSentinel — Step 16: BGP Anomaly Monitor
Connects to RouteViews live feed and detects:
  - Prefix hijacks  (origin AS ≠ expected AS)  → CRITICAL
  - Route leaks     (unexpected transit AS)     → WARNING
  - Prefix withdrawals (known prefix disappears) → INVESTIGATE
"""

import json
import time
import datetime
import pybgpstream
from kafka import KafkaProducer

# ─── Kafka setup ────────────────────────────────────────────────────────────
KAFKA_BROKER = "localhost:9092"
BGP_TOPIC    = "bgp-alerts"

producer = KafkaProducer(
    bootstrap_servers=KAFKA_BROKER,
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)

# ─── Known prefix → AS mapping (our baseline of truth) ──────────────────────
# Format: "prefix": {"owner": "Name", "asn": integer}
KNOWN_PREFIXES = {
    "8.8.8.0/24":       {"owner": "Google DNS",       "asn": 15169},
    "8.8.4.0/24":       {"owner": "Google DNS",       "asn": 15169},
    "1.1.1.0/24":       {"owner": "Cloudflare",       "asn": 13335},
    "1.0.0.0/24":       {"owner": "Cloudflare",       "asn": 13335},
    "9.9.9.0/24":       {"owner": "Quad9",            "asn": 19281},
    "208.67.222.0/24":  {"owner": "OpenDNS",          "asn": 36692},
    "185.220.101.0/24": {"owner": "Torservers",       "asn": 205100},
    "41.231.0.0/16":    {"owner": "Tunisie Telecom",  "asn": 37705},
    "41.248.0.0/15":    {"owner": "Maroc Telecom",    "asn": 36903},
    "196.200.0.0/13":   {"owner": "ARIN Africa",      "asn": 37611},
    "142.250.0.0/15":   {"owner": "Google",           "asn": 15169},
    "172.217.0.0/16":   {"owner": "Google",           "asn": 15169},
    "13.32.0.0/15":     {"owner": "Amazon CloudFront","asn": 16509},
    "104.16.0.0/13":    {"owner": "Cloudflare CDN",   "asn": 13335},
}

# ─── Trusted transit ASes (legitimate backbone carriers) ────────────────────
# Route leaks = traffic going through ASes NOT in this list unexpectedly
TRUSTED_TRANSIT = {
    1299,   # Telia
    174,    # Cogent
    3356,   # Lumen (Level3)
    2914,   # NTT
    6461,   # Zayo
    7018,   # AT&T
    3257,   # GTT
    1273,   # Vodafone
    5511,   # Orange
    36903,  # Maroc Telecom
    37705,  # Tunisie Telecom
    15169,  # Google
    13335,  # Cloudflare
    16509,  # Amazon
    8075,   # Microsoft
}

# ─── Track active prefixes for withdrawal detection ──────────────────────────
# prefix → last seen timestamp
active_prefixes = {}
WITHDRAWAL_TIMEOUT = 120  # seconds before we flag a disappearance

# ─── Alert counter ───────────────────────────────────────────────────────────
alert_count = 0

def send_alert(tier, alert_type, prefix, details):
    """Send a BGP alert to Kafka topic bgp-alerts."""
    global alert_count
    alert_count += 1

    alert = {
        "source":     "BGP",
        "tier":       tier,
        "alert_type": alert_type,
        "prefix":     prefix,
        "timestamp":  datetime.datetime.utcnow().isoformat(),
        **details,
    }

    producer.send(BGP_TOPIC, alert)
    producer.flush()

    # Terminal output
    icons = {"CRITICAL": "🚨", "WARNING": "⚠️ ", "INVESTIGATE": "🔍"}
    icon = icons.get(tier, "?")
    print(f"\n{icon} [{tier}] {alert_type}")
    print(f"   Prefix  : {prefix}")
    for k, v in details.items():
        print(f"   {k:<12}: {v}")
    print(f"   Time    : {alert['timestamp']}")

def check_hijack(prefix, origin_asn, as_path):
    """Detect if the origin AS matches our known mapping."""
    if prefix not in KNOWN_PREFIXES:
        return  # Unknown prefix — not monitoring this one

    expected = KNOWN_PREFIXES[prefix]
    if origin_asn != expected["asn"]:
        send_alert(
            tier="CRITICAL",
            alert_type="PREFIX_HIJACK",
            prefix=prefix,
            details={
                "expected_asn":  expected["asn"],
                "expected_owner": expected["owner"],
                "actual_asn":    origin_asn,
                "as_path":       as_path,
            }
        )

def check_route_leak(prefix, as_path_list):
    """Detect unexpected transit ASes in the path."""
    if prefix not in KNOWN_PREFIXES:
        return

    # Look for any AS in the path that is NOT a trusted transit
    # and NOT the origin AS itself
    if len(as_path_list) < 2:
        return  # Direct peer — no transit to check

    # Transit ASes = everything except the last AS (origin)
    transit_ases = as_path_list[:-1]
    unexpected = [
        asn for asn in transit_ases
        if asn not in TRUSTED_TRANSIT
    ]

    if unexpected:
        send_alert(
            tier="WARNING",
            alert_type="ROUTE_LEAK",
            prefix=prefix,
            details={
                "unexpected_transit": str(unexpected),
                "full_as_path":       str(as_path_list),
                "owner":              KNOWN_PREFIXES[prefix]["owner"],
            }
        )

def check_withdrawal(prefix):
    """Flag known prefixes that suddenly disappear."""
    if prefix in KNOWN_PREFIXES:
        send_alert(
            tier="INVESTIGATE",
            alert_type="PREFIX_WITHDRAWAL",
            prefix=prefix,
            details={
                "owner":        KNOWN_PREFIXES[prefix]["owner"],
                "expected_asn": KNOWN_PREFIXES[prefix]["asn"],
                "note":         "Prefix withdrawn — possible attack preparation",
            }
        )

def parse_as_path(as_path_str):
    """Convert AS path string to list of integers. Handles AS sets {x,y}."""
    result = []
    for token in as_path_str.split():
        token = token.strip("{}")
        try:
            result.append(int(token.split(",")[0]))
        except ValueError:
            pass
    return result

# ─── Main loop ───────────────────────────────────────────────────────────────
print("=" * 60)
print("  NetSentinel BGP Monitor — Step 16")
print("  Connecting to RouteViews live feed...")
print("  Monitoring", len(KNOWN_PREFIXES), "known prefixes")
print("=" * 60)

stream = pybgpstream.BGPStream(
    project="routeviews-stream",
    record_type="updates",
)

try:
    for rec in stream.records():
        for elem in rec:

            prefix   = elem.fields.get("prefix", "")
            as_path  = elem.fields.get("as-path", "")
            etype    = elem.type   # "A" = announcement, "W" = withdrawal

            if not prefix:
                continue

            # Parse AS path into list of integers
            as_path_list = parse_as_path(as_path) if as_path else []
            origin_asn   = as_path_list[-1] if as_path_list else None

            if etype == "A":  # Announcement
                active_prefixes[prefix] = time.time()

                if origin_asn:
                    check_hijack(prefix, origin_asn, as_path)
                    check_route_leak(prefix, as_path_list)

            elif etype == "W":  # Withdrawal
                check_withdrawal(prefix)
                active_prefixes.pop(prefix, None)

            # Print heartbeat every 500 messages so we know it's alive
            if alert_count == 0:
                print(".", end="", flush=True)

except KeyboardInterrupt:
    print(f"\n\nStopped. Total alerts sent: {alert_count}")
    producer.close()
