#!/usr/bin/env bash
# Chạy demo theo kịch bản quay video (docs/demo-video-script.md).
#   ./scripts/demo.sh          dừng chờ Enter giữa các cảnh (người thuyết minh điều khiển nhịp)
#   AUTO=1 ./scripts/demo.sh   tự chạy liên tục, mỗi cảnh nghỉ vài giây
# Nên chạy trên lab vừa dựng: ./scripts/lab.sh down -v && ./scripts/lab.sh up
set -uo pipefail
cd "$(dirname "$0")/.."
LAB=./scripts/lab.sh
AUTO=${AUTO:-0}

C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; N='\033[0m'
scene() { clear; printf "${C}════════════════════════════════════════════════════════════════════${N}\n"; printf "${C}  %s${N}\n" "$1"; printf "${C}════════════════════════════════════════════════════════════════════${N}\n"; [ -n "${2:-}" ] && printf "${Y}  %s${N}\n\n" "$2"; }
run()   { printf "${G}\$ %s${N}\n" "$*"; "$@"; echo; }
pause() { if [ "$AUTO" = 1 ]; then sleep "${1:-4}"; else printf "${Y}[Enter để tiếp tục]${N}"; read -r _; fi; }
wait_bh() { # đợi hết blackhole của scenario, hiển thị đếm ngược
  local s=${1:-65}
  while [ "$s" -gt 0 ]; do printf "\r${Y}  Đợi hết blackhole của scenario (chống alert trùng): %2ds ${N}" "$s"; sleep 1; s=$((s-1)); done; echo
}

scene "CROWDSEC LAB - Chống dò quét, brute force, giới hạn tốc độ, chia sẻ blocklist" \
      "3 máy chủ: web1, web2 (CrowdSec) - web3 (Fail2ban đối chứng). Mạng lab cô lập."
run $LAB status
pause 6

scene "KB1a - Brute force SSH khi CHƯA bảo vệ (simulation mode)" \
      "CrowdSec chỉ phát hiện, không chặn -> kẻ tấn công thử tới khi đúng mật khẩu"
$LAB reset >/dev/null 2>&1
run $LAB simulation on
run $LAB attack ssh web1 60
run $LAB alerts
pause 6

scene "Cấu hình chính" "acquis -> parser -> scenario (leaky bucket) -> profile -> decision -> bouncer"
run cat crowdsec/acquis.yaml
run cat crowdsec/scenarios/lab-http-flood.yaml
run sed -n '1,25p' crowdsec/profiles.yaml
$LAB simulation off >/dev/null 2>&1; $LAB reset >/dev/null 2>&1
wait_bh 50
pause 2

scene "KB1b - Brute force SSH khi CÓ CrowdSec" "Sau vài lần sai, IP bị đưa vào nftables set và mọi gói tin bị DROP"
run $LAB attack ssh web1 30
run $LAB nft web1
pause 6

scene "KB4 - Chia sẻ quyết định chặn giữa các máy chủ" "Chỉ tấn công web1 nhưng web2 cũng chặn (cùng một LAPI)"
run $LAB check attacker
pause 5

scene "KB9 - WAF inline (CrowdSec AppSec)" "Mỗi request được kiểm tra TRƯỚC khi tới ứng dụng - chặn ngay request đầu tiên"
$LAB reset >/dev/null 2>&1
run $LAB attack web web1
printf "${Y}  So sánh: web3 không có AppSec${N}\n"
run $LAB attack web web3
pause 6

scene "KB3 - Giới hạn tốc độ (scenario tự viết lab/http-flood)" "Burst 100 request, duy trì 10 req/s; vượt -> ban 2 phút"
sleep 15; $LAB reset >/dev/null 2>&1
wait_bh 65
run $LAB attack flood web1 12
run $LAB decisions
printf "${Y}  Giới hạn kết nối đồng thời mỗi IP (nginx limit_conn - TCVN 5.12.2.4(e))${N}\n"
run $LAB connlimit
pause 6

scene "KB2b - Quét cổng TCP SYN (nmap -sS)" "Không có log ứng dụng -> tường lửa log gói SYN bị drop, CrowdSec đọc và chặn IP"
$LAB reset >/dev/null 2>&1
wait_bh 65
run $LAB attack portscan web1
docker compose exec -T crowdsec cscli alerts list --since 2m -s crowdsecurity/iptables-scan-multi_ports -l 3
run $LAB check attacker
pause 6

scene "KB2 - Dò quét (nmap + dò file nhạy cảm)" "Request dò quét bị AppSec trả 403; CrowdSec sinh alert và chặn IP"
$LAB reset >/dev/null 2>&1
wait_bh 65
run $LAB attack scan web2
docker compose exec -T crowdsec cscli alerts list --since 2m -l 12
pause 6

scene "KB10 - Brute force đăng nhập web (/admin/, HTTP Basic Auth)" "nginx limit_req làm chậm (429) + scenario tự viết lab/http-auth-bf chặn IP"
$LAB reset >/dev/null 2>&1
wait_bh 65
run $LAB attack webbf web1 20
docker compose exec -T crowdsec cscli alerts list --since 1m -l 6
pause 6

scene "KB5-6 - Blocklist chia sẻ + whitelist" "attacker2 nằm trong blocklist -> bị chặn trước khi tấn công; admin trong whitelist"
$LAB reset >/dev/null 2>&1
run $LAB blocklist
run $LAB check attacker2
run docker compose exec -T admin /opt/attack/http-flood.sh web1 6
run $LAB check admin
pause 6

scene "So sánh với Fail2ban (web3)" "Brute force SSH: Fail2ban chặn được, nhưng chỉ trên chính máy đó"
$LAB reset >/dev/null 2>&1
run $LAB attack ssh web3 25
run $LAB f2b
run $LAB check attacker
run cat docs/comparison-results.md
pause 8

scene "TCVN bổ sung trên web2: khóa tài khoản + giới hạn địa chỉ quản trị" "pam_faillock đếm theo TÀI KHOẢN (bù cho CrowdSec đếm theo IP); AllowUsers admin@10.88.0.5"
$LAB reset >/dev/null 2>&1
wait_bh 65
run $LAB harden
pause 6

scene "Giám sát và tích hợp SIEM" "Grafana: http://127.0.0.1:3000 - alert xuất JSON cho Wazuh"
run $LAB notify 8
docker compose exec -T crowdsec cscli capi status 2>&1 | grep -v -i 'username\|credentials'
pause 6

scene "Hạn chế và đối chiếu TCVN 14423:2026" "Xem docs/limitations.md và docs/tcvn-14423-mapping.md"
run sed -n '/## 6. Tổng kết/,$p' docs/tcvn-14423-mapping.md
$LAB reset >/dev/null 2>&1
printf "${G}Hết demo.${N}\n"
