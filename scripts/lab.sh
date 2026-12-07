#!/usr/bin/env bash
# Điều khiển lab CrowdSec. Chạy ./scripts/lab.sh help để xem các lệnh.
set -euo pipefail
cd "$(dirname "$0")/.."

ATTACKER_IP=10.88.0.66
dc()     { docker compose "$@"; }
cscli()  { docker compose exec -T crowdsec cscli "$@"; }
title()  { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

ensure_env() {
  if [ ! -f .env ]; then
    echo "[*] Tạo .env với API key ngẫu nhiên cho bouncer"
    {
      echo "BOUNCER_KEY_WEB1=$(openssl rand -hex 24)"
      echo "BOUNCER_KEY_WEB2=$(openssl rand -hex 24)"
      echo "GRAFANA_PASSWORD=$(openssl rand -hex 8)"
      grep -E '^(CROWDSEC|PROMETHEUS|GRAFANA)_VERSION=' .env.example || true
    } > .env
    chmod 600 .env
  fi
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
    kind=${2:?ssh|scan|flood}; target=${3:-web1}
    case "$kind" in
      ssh)
        dc exec -T "$target" sh -c 'wc -l < /var/log/lab/auth.log > /tmp/auth.mark'
        dc exec -T attacker /opt/attack/ssh-bruteforce.sh "$target" admin "${4:-60}"
        title "Phía server ${target} (auth.log trong lúc tấn công)"
        dc exec -T "$target" sh -c 'tail -n +$(( $(cat /tmp/auth.mark) + 1 )) /var/log/lab/auth.log > /tmp/seg
          echo "Đăng nhập sai (Failed password): $(grep -c "Failed password" /tmp/seg)"
          echo "Đăng nhập thành công (Accepted)  : $(grep -c "Accepted" /tmp/seg)"' ;;
      scan)  dc exec -T attacker /opt/attack/recon-scan.sh "$target" ;;
      flood) dc exec -T attacker /opt/attack/http-flood.sh "$target" "${4:-30}" ;;
      *) echo "attack ssh|scan|flood [web1|web2]"; exit 1 ;;
    esac ;;
  check)
    shift
    for h in "${@:-attacker attacker2 admin}"; do
      for hh in $h; do dc exec -T "$hh" /opt/attack/check-access.sh web1 web2; done
    done ;;
  decisions) cscli decisions list ;;
  alerts)    cscli alerts list ;;
  alert)     cscli alerts inspect -d "${2:?alert id}" ;;
  metrics)   cscli metrics ;;
  unban)
    ip=${2:-$ATTACKER_IP}
    dc exec -T attacker pkill -KILL -x hydra 2>/dev/null || true
    cscli decisions delete --ip "$ip"
    echo "[*] Chờ bouncer đồng bộ"; sleep 3 ;;
  reset)
    dc exec -T attacker pkill -KILL -x hydra 2>/dev/null || true
    for ip in $ATTACKER_IP 10.88.0.77; do cscli decisions delete --ip "$ip" || true; done
    sleep 6 ;;
  simulation)
    case "${2:?on|off}" in
      on)  cscli simulation enable --global ;;
      off) cscli simulation disable --global ;;
    esac
    reload_crowdsec
    cscli simulation status ;;
  blocklist)
    title "Nhập blocklist chia sẻ (crowdsec/blocklists/shared-blocklist.txt)"
    cscli decisions import -i /blocklists/shared-blocklist.txt --format values \
      --duration 24h --reason "shared-blocklist" --type ban
    sleep 6
    cscli decisions list --origin cscli-import ;;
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
  attack ssh   [web1|web2] Brute force SSH từ attacker
  attack scan  [web1|web2] Dò quét nmap + dò tệp nhạy cảm
  attack flood [web1|web2] HTTP flood (kiểm tra giới hạn tốc độ)
  check [host...]          Kiểm tra attacker/attacker2/admin có truy cập web1/web2 không
  decisions | alerts       Danh sách quyết định chặn / cảnh báo
  alert <id>               Chi tiết một cảnh báo
  metrics                  cscli metrics
  unban [ip] | reset       Gỡ chặn attacker (hoặc ip chỉ định) / gỡ chặn cả 2 attacker
  simulation on|off        Bật/tắt chế độ mô phỏng (phát hiện nhưng không chặn)
  blocklist                Nhập blocklist chia sẻ
  nft [web1|web2]          Xem bảng nftables do bouncer quản lý
  evidence                 Thu thập bằng chứng vào evidence/<thời gian>/
  logs [service] [n]       Xem log container
EOF
    ;;
esac
