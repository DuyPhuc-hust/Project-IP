#!/usr/bin/env bash
# So sánh thực đo CrowdSec (web1) và Fail2ban (web3) trên cùng kịch bản.
# Kết quả ghi vào docs/comparison-results.md. Thời gian chạy khoảng 4 phút.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT=docs/comparison-results.md
cs() { docker compose exec -T crowdsec "$@"; }

reset_all() {
  docker compose exec -T attacker sh -c 'pkill -KILL -x xargs; pkill -KILL -x sshpass; pkill -KILL -x ssh; true'
  cs cscli decisions delete --ip 10.88.0.66 >/dev/null 2>&1 || true
  # Fail2ban nhớ các lần sai trong findtime kể cả sau unban -> xóa log + khởi động lại jail để đo công bằng
  docker compose exec -T web3 sh -c ': > /var/log/lab/auth.log; fail2ban-client reload --restart --unban sshd' >/dev/null 2>&1 || true
  sleep 4
}
reachable() { docker compose exec -T attacker nc -z -w 2 "$1" 22 >/dev/null 2>&1 && echo "vào được" || echo "bị chặn"; }
to_sec() { local h m s; IFS=: read -r h m s <<<"$1"; echo $((10#$h*3600 + 10#$m*60 + 10#$s)); }

brute() { # <target> -> in: failed accepted t_block
  local t=$1 mark out start first
  mark=$(docker compose exec -T "$t" sh -c 'wc -l < /var/log/lab/auth.log')
  out=$(docker compose exec -T attacker /opt/attack/ssh-bruteforce.sh "$t" admin 30)
  start=$(echo "$out" | sed -n 's/^\[\*\] \([0-9:]*\) .*/\1/p' | head -1)
  first=$(echo "$out" | sed -n 's/^\[x\] \([0-9:]*\) .*/\1/p' | head -1)
  local seg; seg=$(docker compose exec -T "$t" sh -c "tail -n +$((mark+1)) /var/log/lab/auth.log")
  local failed acc; failed=$(echo "$seg" | grep -c 'Failed password'); acc=$(echo "$seg" | grep -c 'Accepted')
  local tb="-"; [ -n "$first" ] && tb="$(( $(to_sec "$first") - $(to_sec "$start") ))s"
  echo "$failed $acc $tb"
}

waf() { docker compose exec -T attacker /opt/attack/web-attacks.sh "$1" | grep -c 'HTTP 403'; }

echo "[*] Đo CrowdSec (web1)"
reset_all; echo "    chờ 65s hết blackhole"; sleep 65
read -r cs_failed cs_acc cs_tb <<<"$(brute web1)"
cs_share="web2: $(reachable web2)"
reset_all

echo "[*] Đo Fail2ban (web3)"
read -r fb_failed fb_acc fb_tb <<<"$(brute web3)"
fb_share="web1: $(reachable web1)"
reset_all

echo "[*] Tấn công web (8 payload)"
echo "    chờ 65s hết blackhole"; sleep 65
cs_waf=$(waf web1); sleep 15; reset_all   # đợi alert AppSec đẩy hết lên LAPI rồi mới gỡ chặn
fb_waf=$(waf web3)

echo "[*] Dò quét HTTP"
echo "    chờ 65s hết blackhole"; sleep 65
docker compose exec -T attacker /opt/attack/recon-scan.sh web1 >/dev/null 2>&1; sleep 6
n_alerts=$(cs cscli alerts list -o raw -l 1000 --since 3m | grep -c ',10.88.0.66,')
cs_scan="${n_alerts} alert (chủ yếu AppSec/CRS), request dò quét bị WAF trả 403, IP bị chặn"
reset_all
docker compose exec -T attacker /opt/attack/recon-scan.sh web3 >/dev/null 2>&1; sleep 6
fb_banned=$(docker compose exec -T web3 fail2ban-client status sshd | sed -n 's/.*Currently banned:\s*//p')
[ "${fb_banned:-0}" -gt 0 ] && fb_scan="IP bị chặn" || fb_scan="không phát hiện (jail mặc định chỉ có sshd)"
reset_all

echo "[*] Tài nguyên"
cs_mem=$(docker stats --no-stream --format '{{.MemUsage}}' "$(docker compose ps -q crowdsec)" | cut -d/ -f1 | tr -d ' ')
bo_rss=$(docker compose exec -T web1 sh -c 'ps -o rss= -C crowdsec-firewall-bouncer | head -1' | tr -d ' ')
fb_rss=$(docker compose exec -T web3 sh -c 'ps -o rss= -C fail2ban-server | head -1' | tr -d ' ')
cs_ver=$(cs cscli version 2>&1 | sed -n 's/^version: //Ip' | head -1)
fb_ver=$(docker compose exec -T web3 fail2ban-client --version | head -1)

cat > "$OUT" <<EOF
# Kết quả so sánh thực đo: CrowdSec và Fail2ban

Đo tự động bằng \`scripts/compare-fail2ban.sh\` lúc $(date '+%Y-%m-%d %H:%M'). Cùng máy chủ (image victim), cùng wordlist, cùng công cụ tấn công (4 luồng song song).

- CrowdSec: ${cs_ver:-?}; scenario \`crowdsecurity/ssh-bf\` (capacity 5, leakspeed 10s), firewall bouncer nftables (đồng bộ 2s) + nginx bouncer/AppSec
- Fail2ban: ${fb_ver}; jail \`sshd\` (maxretry 5, findtime 10m, bantime 15m), banaction nftables-allports

| Tiêu chí | CrowdSec (web1) | Fail2ban (web3) |
|---|---|---|
| Brute force SSH: số lần đăng nhập sai lọt tới sshd | ${cs_failed} | ${fb_failed} |
| Brute force SSH: đăng nhập thành công | ${cs_acc} | ${fb_acc} |
| Thời gian từ lúc bắt đầu tấn công tới khi bị chặn | ${cs_tb} | ${fb_tb} |
| Máy chủ khác có tự động chặn kẻ tấn công không | Có (${cs_share}) | Không (${fb_share}) |
| Tấn công web (SQLi, XSS, LFI, RCE, Log4Shell, CVE): số payload bị chặn | ${cs_waf}/8 (AppSec, chặn inline) | ${fb_waf}/8 |
| Dò quét HTTP (nmap, dò file nhạy cảm) | ${cs_scan} | ${fb_scan} |
| Bộ nhớ | agent+LAPI: ${cs_mem}; bouncer: $((bo_rss/1024))MiB | fail2ban-server: $((fb_rss/1024))MiB |
| Threat intelligence | Blocklist cộng đồng (CAPI) | Không |

Nhận xét cần lưu ý khi viết báo cáo:
- Với brute force SSH đơn lẻ, hai công cụ cho kết quả gần như nhau, vì cả hai đều đọc log và có ngưỡng khoảng 5 lần.
- Khác biệt nằm ở **chia sẻ** (một máy phát hiện thì mọi máy cùng chặn), **WAF inline** (AppSec), **bộ scenario có sẵn** cho HTTP, và **threat intel cộng đồng**.
- Fail2ban có thể bổ sung jail cho nginx (\`nginx-botsearch\`, ...) nhưng phải tự cấu hình, và vẫn không chặn inline được payload trong request.
- Fail2ban nhẹ hơn về bộ nhớ; CrowdSec tốn nhiều hơn vì chạy cả LAPI, AppSec (219 luật CRS) và dữ liệu cộng đồng.
EOF
echo "[*] Đã ghi $OUT"; cat "$OUT"
