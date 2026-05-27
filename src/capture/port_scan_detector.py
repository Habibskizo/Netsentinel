from scapy.all import sniff, IP, TCP
from collections import defaultdict

port_counts = defaultdict(int)

def detect_portscan(pkt):
    if IP not in pkt or TCP not in pkt:
        return

    src = pkt[IP].src
    dport = pkt[TCP].dport
    flags = pkt[TCP].flags

    if flags & 0x02:
        port_counts[dport] += 1
        unique_ports = len(port_counts)

        print(f"[INFO] {src} → port {dport}  |  unique ports seen so far: {unique_ports}")

        if unique_ports > 15:
            print(f"[ALERT] Port scan detected from {src}")
            print(f"        Probed {unique_ports} unique ports")
            print(f"        Ports: {list(port_counts.keys())}")
            port_counts.clear()

print("[*] Port scan detector running — listening for SYN packets...")
sniff(prn=detect_portscan, store=False, count=100, iface="lo")
