#!/bin/sh
set -eu

apk add --no-cache iptables >/dev/null

iptables -F FORWARD
iptables -P FORWARD DROP

# Allow established return traffic
iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Trusted -> Servers SMB (allowed)
iptables -A FORWARD -s 172.30.10.0/24 -d 172.30.20.0/24 -p tcp --dport 445 -j ACCEPT

# IoT -> Servers explicitly dropped (simulates camera isolation from NAS)
iptables -A FORWARD -s 172.30.30.0/24 -d 172.30.20.0/24 -j DROP

echo "Lab router firewall active."
tail -f /dev/null
