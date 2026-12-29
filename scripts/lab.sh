#!/usr/bin/env bash
# Điều khiển lab CrowdSec. Chạy ./scripts/lab.sh help để xem các lệnh.
set -euo pipefail
cd "$(dirname "$0")/.."

ATTACKER_IP=10.88.0.66
dc()     { docker compose "$@"; }
cscli()  { docker compose exec -T crowdsec cscli "$@"; }
title()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

ensure_env() {
  touch .env; chmod 600 .env
  # Bổ sung key ngẫu nhiên còn thiếu (an toàn khi chạy lại với .env cũ)
  for k in BOUNCER_KEY_WEB1 BOUNCER_KEY_WEB2 NGINX_KEY_WEB1 NGINX_KEY_WEB2; do
    grep -q "^$k=" .env || echo "$k=$(openssl rand -hex 24)" >> .env
  done
  grep -q '^GRAFANA_PASSWORD=' .env || echo "GRAFANA_PASSWORD=$(openssl rand -hex 8)" >> .env
}

wait_healthy() {
  echo -n "[*] Chờ CrowdSec LAPI sẵn sàng"
  for _ in $(seq 1 90); do
    s=$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q crowdsec)" 2>/dev/null || echo none)
    [ "$s" = healthy ] && { echo " OK"; return 0; }
    echo -n "."; sleep 2
  done
  echo " TIMEOUT"; return 1
}

reload_crowdsec() {
  dc exec -T crowdsec sh -c 'kill -HUP $(pidof crowdsec)'
  sleep 3
}

case "${1:-help}" in
  up)
    ensure_env
    dc up -d --build
    wait_healthy
    sleep 5
    "$0" status
    echo
    echo "Grafana: http://127.0.0.1:3000  (user admin / mật khẩu: GRAFANA_PASSWORD trong .env)"
    ;;
  down)
    shift; dc down "$@" ;;
  status)
    dc ps --format 'table {{.Service}}\t{{.Status}}'
    title "Bouncers đã đăng ký"; cscli bouncers list
    title "Collections"; cscli collections list
    ;;
  attack)
    kind=${2:?ssh|scan|flood|web|webbf|portscan|multi}; target=${3:-web1}
    ATK=${ATK:-attacker}   # máy tấn công (attacker, attacker2, user)
    case "$kind" in
      ssh)
        dc exec -T "$target" sh -c 'wc -l < /var/log/lab/auth.log > /tmp/auth.mark'
        dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/ssh-bruteforce.sh "$target" admin "${4:-60}"
        if [ "${EN:-0}" = 1 ]; then
          title "On server ${target} (auth.log during the attack)"
          dc exec -T "$target" sh -c 'tail -n +$(( $(cat /tmp/auth.mark) + 1 )) /var/log/lab/auth.log > /tmp/seg
            echo "Failed logins (Failed password) : $(grep -c "Failed password" /tmp/seg)"
            echo "Successful logins (Accepted)    : $(grep -c "Accepted" /tmp/seg)"'
        else
          title "Phía server ${target} (auth.log trong lúc tấn công)"
          dc exec -T "$target" sh -c 'tail -n +$(( $(cat /tmp/auth.mark) + 1 )) /var/log/lab/auth.log > /tmp/seg
            echo "Đăng nhập sai (Failed password): $(grep -c "Failed password" /tmp/seg)"
            echo "Đăng nhập thành công (Accepted)  : $(grep -c "Accepted" /tmp/seg)"'
        fi ;;
      scan)  dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/recon-scan.sh "$target" ;;
      flood) dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/http-flood.sh "$target" "${4:-30}" ;;
      web)   dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/web-attacks.sh "$target" ;;
      webbf) dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/http-bruteforce.sh "$target" webadmin "${4:-25}" ;;
      portscan) dc exec -T -e LIMIT="${LIMIT:-60}" -e EN="${EN:-}" "$ATK" /opt/attack/port-scan.sh "$target" ;;
      multi)
        dc exec -T -e EN="${EN:-}" "$ATK" /opt/attack/multi-stage.sh "$target"
        sleep 5
        if [ "${EN:-0}" = 1 ]; then title "CrowdSec correlation: only the multi-stage scenario fired"
        else title "Tương quan CrowdSec: chỉ scenario đa giai đoạn bắn cảnh báo"; fi
        dc exec -T crowdsec cscli alerts list -s lab/multi-stage-attacker -l 3
        dc exec -T crowdsec cscli decisions list ;;
      *) echo "attack ssh|scan|flood|web|webbf|portscan|multi [web1|web2|web3]"; exit 1 ;;
    esac ;;
  check)
    shift
    for h in "${@:-attacker attacker2 admin}"; do
      for hh in $h; do dc exec -T -e EN="${EN:-}" "$hh" /opt/attack/check-access.sh web1 web2; done
    done ;;
  decisions) cscli decisions list ;;
  alerts)    cscli alerts list ;;
  alert)     cscli alerts inspect -d "${2:?alert id}" ;;
  metrics)   cscli metrics ;;
  unban)
    ip=${2:-$ATTACKER_IP}
    dc exec -T attacker sh -c 'pkill -KILL -x hydra; pkill -KILL -x xargs; pkill -KILL -x sshpass; pkill -KILL -x ssh; true'
    cscli decisions delete --ip "$ip"
    echo "[*] Chờ bouncer đồng bộ"; sleep 3 ;;
  reset)
    dc exec -T attacker pkill -KILL -x hydra 2>/dev/null || true
    for h in attacker attacker2 user; do dc exec -T "$h" sh -c 'pkill -KILL -x xargs; pkill -KILL -x sshpass; pkill -KILL -x ssh; pkill -KILL -x curl; pkill -KILL -x nmap; true'; done
    dc exec -T web3 fail2ban-client unban --all >/dev/null 2>&1 || true
    dc exec -T web2 faillock --user student --reset >/dev/null 2>&1 || true
    dc exec -T web2 faillock --user admin --reset >/dev/null 2>&1 || true
    for ip in $ATTACKER_IP 10.88.0.77 10.88.0.44; do cscli decisions delete --ip "$ip" || true; done
    sleep 6 ;;
  simulation)
    case "${2:?on|off}" in
      on)  cscli simulation enable --global ;;
      off) cscli simulation disable --global ;;
    esac
    reload_crowdsec
    cscli simulation status ;;
  blocklist)
    if [ "${EN:-0}" = 1 ]; then title "Import a shared blocklist (crowdsec/blocklists/shared-blocklist.txt)"
    else title "Nhập blocklist chia sẻ (crowdsec/blocklists/shared-blocklist.txt)"; fi
    cscli decisions import -i /blocklists/shared-blocklist.txt --format values \
      --duration 24h --reason "shared-blocklist" --type ban
    sleep 6
    cscli decisions list --origin cscli-import ;;
  f2b)
    dc exec -T web3 fail2ban-client status sshd ;;
  notify)
    if [ "${EN:-0}" = 1 ]; then title "Alerts exported as JSON (for a SIEM/Wazuh to read): /var/log/crowdsec-alerts/alerts.json"
    else title "Alert xuất ra file JSON (để SIEM/Wazuh đọc): /var/log/crowdsec-alerts/alerts.json"; fi
    dc exec -T crowdsec sh -c 'tail -n "${0}" /var/log/crowdsec-alerts/alerts.json' "${2:-10}" \
      | sed -E 's/.*"time": "([^"]*)".*"scenario":"([^"]*)".*/\1  \2/' ;;
  connlimit)
    if [ "${EN:-0}" = 1 ]; then title "Concurrent-connection limit (nginx limit_conn 30/IP) - run from admin so CrowdSec does not block it"
    else title "Giới hạn kết nối đồng thời (nginx limit_conn 30/IP) - chạy từ máy admin để CrowdSec không chặn"; fi
    for c in 20 80; do
      if [ "${EN:-0}" = 1 ]; then echo "--- ${c} concurrent connections, 600 requests:"
      else echo "--- ${c} kết nối đồng thời, 600 request:"; fi
      dc exec -T admin ab -n 600 -c "$c" "http://${2:-web1}/" 2>/dev/null | grep -E 'Complete requests|Non-2xx' || echo "Non-2xx responses: 0"
    done ;;
  harden)
    login() { dc exec -T -e EN="${EN:-}" "$1" /opt/attack/ssh-login.sh web2 "$2" "$3"; }
    if [ "${EN:-0}" = 1 ]; then
      title "TCVN 5.5.2.2(a): pam_faillock locks the account after 5 failures, even if the attacker rotates IPs"
      echo "The attacker goes 'low-and-slow' across 3 IPs: at most 2 tries per IP, 40s apart"
      echo "-> no single IP crosses the ssh-bf (bucket 5, leak 10s) or ssh-slow-bf (bucket 10, leak 60s) threshold"
    else
      title "TCVN 5.5.2.2(a): pam_faillock khóa tài khoản sau 5 lần sai, kể cả khi kẻ tấn công đổi IP"
      echo "Kẻ tấn công 'đi chậm' và luân phiên 3 IP: mỗi IP tối đa 2 lần thử, cách nhau 40s"
      echo "-> không IP nào vượt ngưỡng ssh-bf (xô 5, rò 10s) hay ssh-slow-bf (xô 10, rò 60s)"
    fi
    login attacker  student wrong-1; login attacker2 student wrong-2; login user student wrong-3
    if [ "${EN:-0}" = 1 ]; then echo "  ... waiting 40s"; else echo "  ... chờ 40s"; fi; sleep 40
    login attacker  student wrong-4; login attacker2 student wrong-5
    if [ "${EN:-0}" = 1 ]; then echo "Now try the CORRECT password, from an IP not yet blocked by CrowdSec:"
    else echo "Giờ thử mật khẩu ĐÚNG, từ IP chưa bị CrowdSec chặn:"; fi
    login user student 'N3xtGen-Lab#2026'
    if [ "${EN:-0}" = 1 ]; then echo "The legitimate user is locked out too (downside: an attacker can lock an account on purpose):"
    else echo "Người dùng hợp lệ cũng bị khóa (mặt trái: kẻ tấn công có thể cố tình khóa tài khoản):"; fi
    login admin student 'N3xtGen-Lab#2026'
    echo; dc exec -T web2 faillock --user student
    if [ "${EN:-0}" = 1 ]; then echo "Which IPs did CrowdSec block?"; else echo "CrowdSec chặn IP nào?"; fi
    act=$(cscli decisions list -o raw | awk -F, '$3 ~ /10\.88\.0\.(66|77|44)$/ && $9 !~ /^-/ {print "  " $3 " " $4}')
    if [ "${EN:-0}" = 1 ]; then
      [ -n "$act" ] && echo "$act" || echo "  none yet -> here only faillock catches the slow, IP-rotating attack"
      echo "Admin unlocks: faillock --user student --reset"
    else
      [ -n "$act" ] && echo "$act" || echo "  chưa IP nào -> lúc này chỉ faillock bắt được kiểu tấn công chậm, luân phiên IP"
      echo "Quản trị viên mở khóa: faillock --user student --reset"
    fi
    dc exec -T web2 faillock --user student --reset
    login admin student 'N3xtGen-Lab#2026'
    if [ "${EN:-0}" = 1 ]; then title "TCVN 5.12.2.5: the admin account may SSH only from the admin host (AllowUsers admin@10.88.0.5)"
    else title "TCVN 5.12.2.5: tài khoản quản trị chỉ được SSH từ máy quản trị (AllowUsers admin@10.88.0.5)"; fi
    cscli decisions delete --ip "$ATTACKER_IP" >/dev/null 2>&1 || true; sleep 4   # gỡ ban để thấy rõ tác dụng của AllowUsers
    login attacker admin 'qwerty@123'
    login admin    admin 'qwerty@123' ;;
  fp)
    ./scripts/false-positive.sh ;;
  bench)
    ./scripts/bench-bruteforce.sh "${2:-10}" ;;
  compare)
    ./scripts/compare-fail2ban.sh ;;
  nft)
    dc exec -T "${2:-web1}" nft list table ip crowdsec ;;
  evidence)
    ./scripts/collect-evidence.sh ;;
  logs)
    dc logs --tail "${3:-50}" "${2:-crowdsec}" ;;
  help|*)
    cat <<'EOF'
Cách dùng: ./scripts/lab.sh <lệnh>

  up                       Dựng lab (tạo .env, build, chạy, đợi LAPI)
  down [-v]                Dừng lab (-v: xóa luôn volume)
  status                   Trạng thái container, bouncer, collection
  attack ssh   [web1|web2] Brute force SSH từ attacker (ATK=attacker2|user để đổi máy tấn công)
  attack scan  [web1|web2] Dò quét nmap + dò tệp nhạy cảm
  attack flood [web1|web2] HTTP flood (kiểm tra giới hạn tốc độ)
  attack web   [web1|web3] SQLi/XSS/LFI/RCE/Log4Shell (AppSec chặn inline trên web1/web2)
  attack webbf [web1|web3] Brute force đăng nhập web (HTTP Basic Auth /admin/)
  attack portscan [web1]   Quét cổng TCP SYN (nmap -sS), phát hiện qua log tường lửa
  attack multi [web1]      Tấn công đa giai đoạn "chậm & lén" (correlation lab/multi-stage-attacker)
  harden                   web2: pam_faillock (khóa tài khoản) + giới hạn địa chỉ quản trị
  check [host...]          Kiểm tra attacker/attacker2/admin có truy cập web1/web2 không
  decisions | alerts       Danh sách quyết định chặn / cảnh báo
  alert <id>               Chi tiết một cảnh báo
  metrics                  cscli metrics
  unban [ip] | reset       Gỡ chặn attacker (hoặc ip chỉ định) / gỡ chặn tất cả (cả Fail2ban)
  simulation on|off        Bật/tắt chế độ mô phỏng (phát hiện nhưng không chặn)
  blocklist                Nhập blocklist chia sẻ
  nft [web1|web2]          Xem bảng nftables do bouncer quản lý
  f2b                      Trạng thái Fail2ban trên web3 (máy đối chứng)
  notify [n]               Xem n alert gần nhất trong file JSON xuất cho SIEM
  connlimit [web1]         Giới hạn kết nối đồng thời mỗi IP (20 so với 80 kết nối)
  fp                       Đo chặn nhầm người dùng hợp lệ, ghi docs/false-positive-results.md
  bench [n]                Đo lặp n lần brute force SSH (CrowdSec/Fail2ban), ghi docs/bruteforce-stats.md
  compare                  Đo so sánh CrowdSec và Fail2ban, ghi docs/comparison-results.md
  evidence                 Thu thập bằng chứng vào evidence/<thời gian>/
  logs [service] [n]       Xem log container
EOF
    ;;
esac
