#!/usr/bin/env bash
# Bản demo RÚT GỌN, DỄ NHÌN để quay video: chỉ 3 cảnh đinh, nhiều dòng giải thích trên màn hình.
#   AUTO=1 PAUSE=9 ./scripts/demo-video-ro.sh   (tự chạy, dừng 9s cuối mỗi bước để đọc kịp)
#   ./scripts/demo-video-ro.sh                   (Enter để sang bước tiếp theo)
set -uo pipefail
cd "$(dirname "$0")/.."
LAB=./scripts/lab.sh
AUTO=${AUTO:-0}
C='\033[1;36m'; Y='\033[1;33m'; G='\033[1;32m'; R='\033[1;31m'; N='\033[0m'
scene() { clear; printf "${C}══════════════════════════════════════════════════════════════════════${N}\n${C}  %s${N}\n${C}══════════════════════════════════════════════════════════════════════${N}\n\n" "$1"; }
say()   { printf "${Y}  » %s${N}\n" "$*"; }
good()  { printf "${G}  ✓ %s${N}\n" "$*"; }
bad()   { printf "${R}  ✗ %s${N}\n" "$*"; }
run()   { printf "${G}\$ %s${N}\n" "$*"; "$@"; echo; }
pause() { if [ "$AUTO" = 1 ]; then sleep "${PAUSE:-9}"; else printf "${Y}[Enter]${N}"; read -r _; fi; }
brk()   { if [ "$AUTO" = 1 ]; then sleep "${1:-3}"; fi; }
quiet() { "$@" >/dev/null 2>&1; }
T0=$(date +%s)

# ---------------------------------------------------------------- Mở đầu
scene "CROWDSEC - CHẶN BRUTE FORCE & TẤN CÔNG WEB"
say "Lab gồm: web1, web2 bảo vệ bằng CrowdSec; web3 đối chứng dùng Fail2ban."
say "Tất cả trong mạng cô lập 10.88.0.0/24."
echo
quiet $LAB reset
run docker compose ps --format 'table {{.Service}}\t{{.Status}}'
pause

# ---------------------------------------------------------------- Cảnh 1
scene "CẢNH 1 - BRUTE FORCE SSH: KHÔNG bảo vệ  so với  CÓ CROWDSEC"
say "Phần A: TẮT chặn (simulation) để xem nếu không có bảo vệ thì sao."
quiet $LAB simulation on
echo
say "Máy hacker thử liên tục mật khẩu tài khoản admin trên web1..."
ATK=attacker2 run $LAB attack ssh web1 45
bad "Hacker DÒ RA mật khẩu đúng -> không bảo vệ thì mất tài khoản."
pause

say "Phần B: BẬT CrowdSec lên. Vẫn đúng cuộc tấn công đó."
quiet $LAB simulation off; quiet $LAB reset
echo
ATK=attacker run $LAB attack ssh web1 15
good "Dòng 'Đăng nhập thành công: 0' -> hacker KHÔNG vào được."
good "Chỉ sai vài lần là bị chặn, các lần sau đều timeout."
echo
say "Xem tường lửa web1: IP hacker đã bị nạp vào danh sách chặn."
run docker compose exec -T web1 nft list set ip crowdsec crowdsec-blacklists-crowdsec
good "Mọi gói tin từ IP này giờ bị DROP ngay ở nhân hệ điều hành."
pause

# ---------------------------------------------------------------- Cảnh 2
scene "CẢNH 2 - CHIA SẺ CHẶN (điều Fail2ban KHÔNG làm được)"
say "Chú ý: nãy giờ hacker CHỈ tấn công web1."
say "Kiểm tra xem web2 (chưa bị đụng tới) có chặn con IP đó không:"
echo
run $LAB check attacker
good "web1 VÀ web2 đều chặn - dù web2 chưa hề bị tấn công."
say "Vì cả hai dùng chung một sổ đen trung tâm (LAPI):"
say "một máy phát hiện -> mọi máy cùng chặn."
pause

# ---------------------------------------------------------------- Cảnh 3
scene "CẢNH 3 - WAF CHẶN MÃ ĐỘC NGAY REQUEST ĐẦU"
quiet $LAB reset
say "Bắn 8 payload mã độc (SQLi, XSS, LFI, RCE, Log4Shell...) vào web1 có WAF."
say "Khác brute force: chỉ MỘT request độc cũng đủ hại, nên phải chặn ngay."
echo
run $LAB attack web web1
good "web1: cả 8/8 bị trả 403 - chặn NGAY, request không tới được ứng dụng."
echo
say "Cùng 8 payload đó, bắn vào web3 (chỉ có Fail2ban, không có WAF):"
run $LAB attack web web3
bad "web3: payload LỌT HẾT (200) - Fail2ban chỉ đọc log sau, không soi nội dung."
say "Kết quả: 8/8  so với  0/8."
pause

# ---------------------------------------------------------------- Chốt
scene "TÓM TẮT"
good "1. Phát hiện & chặn brute force sau vài giây (hacker không vào được)."
good "2. Chia sẻ lệnh chặn sang mọi máy chủ (web1 phát hiện, web2 cũng chặn)."
good "3. Chặn mã độc web ngay request đầu: 8/8 so với Fail2ban 0/8."
echo
say "Số liệu so sánh chi tiết với Fail2ban: xem báo cáo và slide."
quiet $LAB reset
printf "\n${G}Hết demo (%ds).${N}\n" $(( $(date +%s) - T0 ))
brk 4
