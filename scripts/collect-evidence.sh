#!/usr/bin/env bash
# Thu thập bằng chứng (log, cấu hình, trạng thái) phục vụ bảng đối chiếu TCVN 11930:2017.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT="evidence/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
run() { local f=$1; shift; echo "\$ $*" > "$OUT/$f"; "$@" >> "$OUT/$f" 2>&1; echo "  -> $OUT/$f"; }
cs() { docker compose exec -T crowdsec "$@"; }

echo "[*] Thu thập bằng chứng vào $OUT"
run 01-version.txt          cs cscli version
run 02-hub.txt              cs cscli hub list
run 03-acquisition.txt      cs cat /etc/crowdsec/acquis.yaml
run 04-profiles.txt         cs cat /etc/crowdsec/profiles.yaml
run 05-whitelist.txt        cs cat /etc/crowdsec/parsers/s02-enrich/lab-whitelist.yaml
run 06-scenario-ratelimit.txt cs cat /etc/crowdsec/scenarios/lab-http-flood.yaml
run 07-bouncers.txt         cs cscli bouncers list
run 08-machines.txt         cs cscli machines list
run 09-alerts.txt           cs cscli alerts list -l 100
run 10-decisions.txt        cs cscli decisions list
run 11-decisions-all.txt    cs sh -c 'cscli decisions list -a -o raw | head -n 30; echo ...; echo "Tổng (kể cả CAPI): $(cscli decisions list -a -o raw | tail -n +2 | wc -l)"'
run 12-metrics.txt          cs cscli metrics
run 13-capi.txt             cs cscli capi status
run 14-nft-web1.txt         docker compose exec -T web1 sh -c 'nft -t list table ip crowdsec; echo "# Phần tử của các set do lab tạo (set CAPI hàng nghìn IP được lược bỏ):"; nft list set ip crowdsec crowdsec-blacklists-crowdsec; nft list set ip crowdsec crowdsec-blacklists-cscli-import 2>/dev/null; true'
run 15-nft-web2.txt         docker compose exec -T web2 sh -c 'nft -t list table ip crowdsec; echo "# Phần tử của các set do lab tạo (set CAPI hàng nghìn IP được lược bỏ):"; nft list set ip crowdsec crowdsec-blacklists-crowdsec; nft list set ip crowdsec crowdsec-blacklists-cscli-import 2>/dev/null; true'
run 16-authlog-web1.txt     docker compose exec -T web1 tail -n 200 /var/log/lab/auth.log
run 17-nginx-web1.txt       docker compose exec -T web1 tail -n 200 /var/log/lab/nginx-access.log
run 18-bouncer-log-web1.txt docker compose exec -T web1 tail -n 100 /var/log/crowdsec-firewall-bouncer.log
run 19-crowdsec-log.txt     docker compose logs --no-color --tail 300 crowdsec
run 20-db-retention.txt     cs cscli config show --key Config.DbConfig.Flush
run 21-connlimit.txt        ./scripts/lab.sh connlimit web1
run 22-appsec-web1.txt      docker compose exec -T attacker /opt/attack/web-attacks.sh web1
run 23-no-appsec-web3.txt   docker compose exec -T attacker /opt/attack/web-attacks.sh web3
run 24-fail2ban-web3.txt    docker compose exec -T web3 fail2ban-client status sshd
run 25-alerts-json.txt      cs sh -c 'tail -n 20 /var/log/crowdsec-alerts/alerts.json'
run 26-nginx-site.txt       docker compose exec -T web1 cat /etc/nginx/conf.d/lab.conf
run 27-faillock-web2.txt    docker compose exec -T web2 sh -c 'cat /etc/security/faillock.conf; echo; cat /etc/pam.d/common-auth; echo; grep -i faillock /var/log/lab/auth.log | tail -n 20'
run 28-sshd-harden-web2.txt docker compose exec -T web2 sh -c 'cat /etc/ssh/sshd_config.d/harden.conf; grep "not allowed because" /var/log/lab/auth.log | tail -n 10'
run 29-http-auth-bf.txt     cs sh -c 'cat /etc/crowdsec/scenarios/lab-http-auth-bf.yaml; echo; cscli alerts list -s lab/http-auth-bf -l 10'
run 30-portscan.txt         sh -c 'docker compose exec -T web1 cat /etc/labfw.nft; echo; docker compose exec -T web1 tail -n 5 /var/log/lab/fw.log; echo; docker compose exec -T crowdsec cscli alerts list -s crowdsecurity/iptables-scan-multi_ports -l 5'
# Che thông tin không nên công khai (tên đăng nhập CAPI, API key trong .env) để có thể đưa vào báo cáo/repo
keys=$(grep -E '^(BOUNCER_KEY|NGINX_KEY|GRAFANA_PASSWORD)' .env 2>/dev/null | cut -d= -f2-)
for f in "$OUT"/*.txt; do
  sed -i.bak -E 's/(Trying to authenticate with username )[^ ]+/\1<đã che>/; s/(login: )[0-9a-f]{20,}/\1<đã che>/' "$f"
  for k in $keys; do [ -n "$k" ] && sed -i.bak "s/$k/<đã che>/g" "$f"; done
  rm -f "$f.bak"
done
echo "[*] Xong. Lưu ý: bước 22 có thể làm attacker bị ban (AppSec) -> chạy ./scripts/lab.sh reset nếu cần."
