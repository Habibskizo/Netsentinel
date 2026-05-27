from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
from kafka import KafkaProducer
import time
import csv
import os
import json

# ── Kafka setup ───────────────────────────────────────────────
producer = KafkaProducer(
    bootstrap_servers="localhost:9092",
    value_serializer=lambda v: json.dumps(v).encode("utf-8"),
)
TOPIC = "network-flows"

# ── Flow storage ──────────────────────────────────────────────
flows = {}
FLOW_TIMEOUT = 10
OUTPUT_FILE = "/home/lowkey/ids-project/step10/flows.csv"

FIELDS = [
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "duration", "total_packets", "total_bytes",
    "avg_packet_size", "syn_count", "ack_count",
    "fin_count", "rst_count", "syn_ack_ratio",
    "bytes_per_second"
]

if not os.path.exists(OUTPUT_FILE):
    with open(OUTPUT_FILE, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()

# ── Flow creation ─────────────────────────────────────────────
def create_flow(src_ip, dst_ip, sport, dport, proto):
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": sport,
        "dst_port": dport,
        "protocol": proto,
        "start_time": time.time(),
        "last_seen": time.time(),
        "total_packets": 0,
        "total_bytes": 0,
        "syn_count": 0,
        "ack_count": 0,
        "fin_count": 0,
        "rst_count": 0,
    }

# ── Feature export ────────────────────────────────────────────
flow_id = 0

def export_flow(flow):
    global flow_id
    flow_id += 1

    duration = flow["last_seen"] - flow["start_time"]
    if duration == 0:
        duration = 0.001

    avg_pkt_size = flow["total_bytes"] / flow["total_packets"] \
                   if flow["total_packets"] > 0 else 0

    syn_ack_ratio = flow["ack_count"] / flow["syn_count"] \
                    if flow["syn_count"] > 0 else 0

    bytes_per_sec = flow["total_bytes"] / duration
    pkts_per_sec  = flow["total_packets"] / duration

    # ── Write to CSV (unchanged from step05) ─────────────────
    row = {
        "src_ip":           flow["src_ip"],
        "dst_ip":           flow["dst_ip"],
        "src_port":         flow["src_port"],
        "dst_port":         flow["dst_port"],
        "protocol":         flow["protocol"],
        "duration":         round(duration, 4),
        "total_packets":    flow["total_packets"],
        "total_bytes":      flow["total_bytes"],
        "avg_packet_size":  round(avg_pkt_size, 2),
        "syn_count":        flow["syn_count"],
        "ack_count":        flow["ack_count"],
        "fin_count":        flow["fin_count"],
        "rst_count":        flow["rst_count"],
        "syn_ack_ratio":    round(syn_ack_ratio, 4),
        "bytes_per_second": round(bytes_per_sec, 2),
    }

    with open(OUTPUT_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writerow(row)

    # ── Send to Kafka with XGBoost feature names ──────────────
    kafka_msg = {
        "flow_id":                   flow_id,
        "src_ip":                    flow["src_ip"],
        "dst_ip":                    flow["dst_ip"],
        # XGBoost features — mapped from step05 names
        "Flow Duration":             round(duration * 1_000_000, 2), # convert to microseconds like CICIDS2017
        "Total Fwd Packets":         flow["total_packets"],
        "Total Backward Packets":    0,          # not tracked — honest limitation
        "Flow Packets/s":            round(pkts_per_sec, 4),
        "Flow Bytes/s":              round(bytes_per_sec, 4),
        "Packet Length Mean":        round(avg_pkt_size, 2),
        "SYN Flag Count":            flow["syn_count"],
        "ACK Flag Count":            flow["ack_count"],
        "RST Flag Count":            flow["rst_count"],
        "Average Packet Size":       round(avg_pkt_size, 2),
    }

    producer.send(TOPIC, value=kafka_msg)

    print(f"[FLOW {flow_id:>4}] "
          f"{flow['src_ip']}:{flow['src_port']} → "
          f"{flow['dst_ip']}:{flow['dst_port']} | "
          f"pkts={flow['total_packets']} | "
          f"bytes={flow['total_bytes']} | "
          f"sent to Kafka ✅")

# ── Packet handler (identical to step05) ─────────────────────
def process_packet(pkt):
    if IP not in pkt:
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto  = pkt[IP].proto
    size   = len(pkt)

    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        flags = pkt[TCP].flags
        syn = 1 if (flags & 0x02) else 0
        ack = 1 if (flags & 0x10) else 0
        fin = 1 if (flags & 0x01) else 0
        rst = 1 if (flags & 0x04) else 0
    elif UDP in pkt:
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        syn = ack = fin = rst = 0
    else:
        return

    flow_key = (src_ip, dst_ip, sport, dport, proto)

    if flow_key not in flows:
        flows[flow_key] = create_flow(src_ip, dst_ip, sport, dport, proto)

    flow = flows[flow_key]
    flow["total_packets"] += 1
    flow["total_bytes"]   += size
    flow["syn_count"]     += syn
    flow["ack_count"]     += ack
    flow["fin_count"]     += fin
    flow["rst_count"]     += rst
    flow["last_seen"]      = time.time()

    if fin or rst:
        export_flow(flow)
        del flows[flow_key]
        return

    timed_out = [k for k, v in flows.items()
                 if time.time() - v["last_seen"] > FLOW_TIMEOUT]
    for k in timed_out:
        export_flow(flows[k])
        del flows[k]

# ── Main ──────────────────────────────────────────────────────
print("[*] NetSentinel live pipeline starting...")
print(f"[*] Saving flows to {OUTPUT_FILE}")
print(f"[*] Sending flows to Kafka topic '{TOPIC}'")
print("[*] Sniffing on loopback interface — generate traffic to test")
print()

sniff(prn=process_packet, store=False, iface="lo")
