#!/bin/bash
# Run this after reboot to restore all iptables blocks from audit.log
grep '"action": "BLOCKED"' /home/lowkey/ids-project/step12/audit.log \
  | python3 -c "
import sys, json
for line in sys.stdin:
    ip = json.loads(line)['src_ip']
    print(f'iptables -A INPUT -s {ip} -j DROP')
" | sudo bash
echo "[SOAR] Firewall rules restored from audit.log"
