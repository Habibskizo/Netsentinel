from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time
import csv
import os

# ── Flow storage ──────────────────────────────────────────────
# Each key is a 5-tuple. Each value is a dict of statistics.
flows = {}

# How long a flow can be idle before we consider it finished
FLOW_TIMEOUT = 10  # seconds

# Where we save our extracted features
OUTPUT_FILE = "/app/flows.csv"

# ── CSV setup ─────────────────────────────────────────────────
# Define the column names — these become our ML features
FIELDS = [
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
    "duration", "total_packets", "total_bytes",
    "avg_packet_size", "syn_count", "ack_count",
    "fin_count", "rst_count", "syn_ack_ratio",
    "bytes_per_second"
]

# Create CSV file with header if it doesn't exist
if not os.path.exists(OUTPUT_FILE):
    with open(OUTPUT_FILE, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()

# ── Flow creation ─────────────────────────────────────────────
def create_flow(src_ip, dst_ip, sport, dport, proto):
    """Initialize a blank flow record when we see it for the first time."""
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
def export_flow(flow):
    """Convert raw flow stats into computed features and save to CSV."""
    duration = flow["last_seen"] - flow["start_time"]

    # Avoid division by zero on very short flows
    if duration == 0:
        duration = 0.001

    avg_pkt_size = flow["total_bytes"] / flow["total_packets"] \
                   if flow["total_packets"] > 0 else 0

    syn_ack_ratio = flow["ack_count"] / flow["syn_count"] \
                    if flow["syn_count"] > 0 else 0

    bytes_per_sec = flow["total_bytes"] / duration

    row = {
        "src_ip":          flow["src_ip"],
        "dst_ip":          flow["dst_ip"],
        "src_port":        flow["src_port"],
        "dst_port":        flow["dst_port"],
        "protocol":        flow["protocol"],
        "duration":        round(duration, 4),
        "total_packets":   flow["total_packets"],
        "total_bytes":     flow["total_bytes"],
        "avg_packet_size": round(avg_pkt_size, 2),
        "syn_count":       flow["syn_count"],
        "ack_count":       flow["ack_count"],
        "fin_count":       flow["fin_count"],
        "rst_count":       flow["rst_count"],
        "syn_ack_ratio":   round(syn_ack_ratio, 4),
        "bytes_per_second": round(bytes_per_sec, 2),
    }

    with open(OUTPUT_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writerow(row)

    print(f"[FLOW] {flow['src_ip']}:{flow['src_port']} → "
          f"{flow['dst_ip']}:{flow['dst_port']} | "
          f"pkts={flow['total_packets']} | "
          f"bytes={flow['total_bytes']} | "
          f"syn/ack={flow['syn_count']}/{flow['ack_count']}")

# ── Packet handler ────────────────────────────────────────────
def process_packet(pkt):
    if IP not in pkt:
        return

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst
    proto  = pkt[IP].proto
    size   = len(pkt)

    # Extract transport layer info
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
        return  # ignore ICMP and others for now

    # Build the flow key — the 5-tuple that identifies a conversation
    flow_key = (src_ip, dst_ip, sport, dport, proto)

    # Create flow if we haven't seen this conversation before
    if flow_key not in flows:
        flows[flow_key] = create_flow(src_ip, dst_ip, sport, dport, proto)

    # Update flow statistics
    flow = flows[flow_key]
    flow["total_packets"] += 1
    flow["total_bytes"]   += size
    flow["syn_count"]     += syn
    flow["ack_count"]     += ack
    flow["fin_count"]     += fin
    flow["rst_count"]     += rst
    flow["last_seen"]      = time.time()

    # FIN or RST means the connection is closing — export immediately
    if fin or rst:
        export_flow(flow)
        del flows[flow_key]
        return

    # Check all flows for timeout — export and remove idle ones
    timed_out = [k for k, v in flows.items()
                 if time.time() - v["last_seen"] > FLOW_TIMEOUT]
    for k in timed_out:
        export_flow(flows[k])
        del flows[k]

# ── Main ──────────────────────────────────────────────────────
print("[*] Feature extractor running...")
print(f"[*] Saving flows to {OUTPUT_FILE}")
print("[*] Generate traffic in another terminal to see flows appear")
print()

sniff(prn=process_packet, store=False, iface="lo")
