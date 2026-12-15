#!/usr/bin/env bash
# Quét cổng TCP SYN (nmap -sS) - kiểu dò quét không để lại log ứng dụng.
# Tường lửa máy chủ log các gói SYN bị drop -> CrowdSec (iptables-scan-multi_ports) phát hiện và chặn IP.
t=${1:-web1}
if [ "${EN:-0}" = 1 ]; then echo "[*] $(date +%T) nmap SYN scan, top 1000 ports of ${t}"
else echo "[*] $(date +%T) nmap SYN scan 1000 cổng phổ biến của ${t}"; fi
timeout "${LIMIT:-60}" nmap -sS -T4 -Pn --top-ports 1000 --max-retries 1 --host-timeout 60s "$t" 2>&1 | grep -E 'open|filtered|closed|Nmap done|scan report|PORT'
if [ "${EN:-0}" = 1 ]; then echo "[*] $(date +%T) done (up to ${LIMIT:-60}s; once the IP is blocked, every port stops responding)"
else echo "[*] $(date +%T) xong (tối đa ${LIMIT:-60}s; khi IP đã bị chặn, mọi cổng đều không phản hồi)"; fi
