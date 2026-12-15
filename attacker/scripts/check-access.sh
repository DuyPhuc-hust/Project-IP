#!/usr/bin/env bash
# Kiểm tra máy hiện tại còn truy cập được SSH/HTTP của các server không.
set -u
targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(web1 web2)
if [ "${EN:-0}" = 1 ]; then M_OPEN="OPEN"; M_BLOCK="BLOCKED"; else M_OPEN="MỞ"; M_BLOCK="BỊ CHẶN"; fi
for t in "${targets[@]}"; do
  if nc -z -w 2 "$t" 22 >/dev/null 2>&1; then ssh_s="$M_OPEN"; else ssh_s="$M_BLOCK"; fi
  code=$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://${t}/" || true)
  if [ "$code" = "000" ] || [ -z "$code" ]; then web_s="$M_BLOCK"; else web_s="HTTP ${code}"; fi
  printf '%-9s -> %-5s  ssh: %-8s  web: %s\n' "$(hostname)" "$t" "$ssh_s" "$web_s"
done
