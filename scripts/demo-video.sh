#!/usr/bin/env bash
# Bản demo RÚT GỌN để quay video (≤ 10 phút). Không phải chờ blackhole giữa các cảnh:
# mỗi cảnh dùng một máy tấn công / scenario khác nhau (blackhole tính theo từng cặp scenario + IP).
#   ./scripts/demo-video.sh          Enter để sang cảnh tiếp theo (người thuyết minh điều khiển nhịp)
#   AUTO=1 ./scripts/demo-video.sh   tự chạy liên tục (PAUSE=8 để dừng lâu hơn cuối mỗi cảnh)
# Bản đầy đủ: ./scripts/demo.sh
set -uo pipefail
cd "$(dirname "$0")/.."
LAB=./scripts/lab.sh
AUTO=${AUTO:-0}
C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; N='\033[0m'
scene() { clear; printf "${C}══════════════════════════════════════════════════════════════════════${N}\n${C}  %s${N}\n${C}══════════════════════════════════════════════════════════════════════${N}\n" "$1"; [ -n "${2:-}" ] && printf "${Y}  %s${N}\n\n" "$2"; }
run()   { printf "${G}\$ %s${N}\n" "$*"; "$@"; echo; }
say()   { printf "${Y}  %s${N}\n" "$*"; }
pause() { if [ "$AUTO" = 1 ]; then sleep "${PAUSE:-${1:-3}}"; else printf "${Y}[Enter]${N}"; read -r _; fi; }
quiet() { "$@" >/dev/null 2>&1; }
T0=$(date +%s)

scene "CROWDSEC LAB - chống dò quét, brute force, giới hạn tốc độ, chia sẻ blocklist" \
      "web1, web2: CrowdSec (web2 thêm faillock) - web3: Fail2ban đối chứng - mạng lab cô lập"
quiet $LAB reset
run docker compose ps --format 'table {{.Service}}\t{{.Status}}'
run docker compose exec -T crowdsec cscli bouncers list
pause

scene "1. Brute force SSH khi CHƯA chặn (simulation mode) - máy attacker2" "CrowdSec chỉ phát hiện -> kẻ tấn công thử tới khi đúng mật khẩu"
quiet $LAB simulation on
ATK=attacker2 run $LAB attack ssh web1 45
run docker compose exec -T crowdsec cscli alerts list -l 3
quiet $LAB simulation off; quiet $LAB reset
pause

scene "2. Brute force SSH khi CÓ CrowdSec - máy attacker" "Vài lần sai -> IP vào nftables set, mọi gói tin bị DROP; web2 cũng chặn (chia sẻ qua LAPI)"
run $LAB attack ssh web1 15
run docker compose exec -T web1 nft list set ip crowdsec crowdsec-blacklists-crowdsec
run $LAB check attacker
pause

scene "3. Tấn công web: WAF inline (CrowdSec AppSec)" "Mỗi request được kiểm tra TRƯỚC khi tới ứng dụng"
quiet $LAB reset
run $LAB attack web web1
say "web3 (Fail2ban, không có WAF):"
run $LAB attack web web3
pause

scene "4. Giới hạn tốc độ - máy user" "Scenario tự viết lab/http-flood: dồn tối đa 100 request, duy trì 10 req/s; vượt -> ban 2 phút"
ATK=user run $LAB attack flood web1 8
run docker compose exec -T crowdsec cscli decisions list -i 10.88.0.44
say "Giới hạn kết nối đồng thời mỗi IP (nginx limit_conn 30):"
run $LAB connlimit
pause

scene "5. Quét cổng TCP SYN - máy attacker" "Không có log ứng dụng -> tường lửa log gói SYN bị drop, CrowdSec đọc và chặn IP"
sleep 10; quiet $LAB reset   # đợi alert AppSec của cảnh 3 đẩy hết lên LAPI rồi mới gỡ chặn
LIMIT=15 run $LAB attack portscan web1
run docker compose exec -T crowdsec cscli alerts list -s crowdsecurity/iptables-scan-multi_ports -l 2
pause

scene "6. Dò quét HTTP (dò file nhạy cảm) - máy attacker2" "Request dò quét bị AppSec trả 403, IP bị chặn"
quiet $LAB reset
ATK=attacker2 run $LAB attack scan web2
run docker compose exec -T crowdsec cscli decisions list -i 10.88.0.77
pause

scene "7. Brute force đăng nhập web (/admin/) - máy attacker" "nginx limit_req làm chậm (429) + scenario tự viết lab/http-auth-bf chặn IP"
quiet $LAB reset
run $LAB attack webbf web1 12
pause

scene "8. Blocklist chia sẻ và whitelist" "attacker2 có trong blocklist -> bị chặn trước khi tấn công; admin trong whitelist không bao giờ bị chặn"
quiet $LAB reset
run $LAB blocklist
run $LAB check attacker2 admin
pause

scene "9. So sánh: Fail2ban trên web3" "Fail2ban chặn được brute force, nhưng chỉ trên chính máy đó"
quiet $LAB reset
run docker compose exec -T attacker /opt/attack/ssh-bruteforce.sh web3 admin 12
run $LAB f2b
run $LAB check attacker
run sed -n '/^| Tiêu chí/,/^$/p' docs/comparison-results.md
pause

scene "10. TCVN 11930 trên web2: khóa tài khoản + giới hạn địa chỉ quản trị" "pam_faillock đếm theo TÀI KHOẢN, bù cho CrowdSec đếm theo IP"
quiet $LAB reset
run $LAB harden
pause

scene "11. Giám sát và xuất cảnh báo cho SIEM" "Grafana: http://127.0.0.1:3000 - mỗi alert là một dòng JSON để Wazuh đọc"
run $LAB notify 6
docker compose exec -T crowdsec cscli capi status 2>&1 | grep -v -i 'username\|credentials'
quiet $LAB reset
printf "\n${G}Hết demo (%ds).${N}\n" $(( $(date +%s) - T0 ))
