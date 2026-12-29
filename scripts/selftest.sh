#!/usr/bin/env bash
# Kiểm thử tự động toàn bộ kịch bản. Dùng sau khi ./scripts/lab.sh up.
# Thời gian chạy khoảng 12 phút (có chờ blackhole giữa các kịch bản).
set -uo pipefail
cd "$(dirname "$0")/.."
LAB=./scripts/lab.sh
pass=0; fail=0
ok()   { printf '\033[32m[PASS]\033[0m %s\n' "$*"; pass=$((pass+1)); }
ko()   { printf '\033[31m[FAIL]\033[0m %s\n' "$*"; fail=$((fail+1)); }
step() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
cs()   { docker compose exec -T crowdsec "$@"; }
access() { docker compose exec -T "$1" /opt/attack/check-access.sh "$2" | grep -q "ssh: MỞ"; }  # 0 = còn truy cập được

step "0. Trạng thái"
[ "$(cs cscli bouncers list -o raw | grep -c ',api-key')" -ge 2 ] && ok "2 bouncer đã đăng ký" || ko "thiếu bouncer"
cs cscli parsers list -o raw | grep -q '^crowdsecurity/whitelists,' && ko "crowdsecurity/whitelists vẫn bật" || ok "đã tắt whitelist IP private mặc định"
$LAB reset >/dev/null 2>&1

step "1a. Brute force SSH khi simulation (không chặn)"
$LAB simulation on >/dev/null 2>&1
out=$($LAB attack ssh web1 60 2>&1)
echo "$out" | grep -q 'Accepted)  : 1' && ok "không chặn thì brute force đăng nhập được" || ko "1a: không tìm ra mật khẩu"
cs cscli alerts list -o raw | grep -q 'ssh-bf' && ok "vẫn sinh alert ssh-bf" || ko "1a: không có alert"
$LAB simulation off >/dev/null 2>&1
$LAB reset >/dev/null 2>&1
echo "    (chờ 65s hết blackhole)"; sleep 65

step "1b. Brute force SSH khi chặn thật"
out=$($LAB attack ssh web1 30 2>&1)
echo "$out" | grep -E 'Failed password|Accepted'
echo "$out" | grep -q 'Accepted)  : 0' && ok "không đăng nhập được" || ko "1b: brute force đăng nhập được"
access attacker web1 && ko "attacker vẫn vào được web1" || ok "attacker bị chặn trên web1"

step "4. Chia sẻ decision giữa 2 server"
access attacker web2 && ko "web2 không chặn" || ok "attacker bị chặn trên web2 (không bị tấn công trực tiếp)"
docker compose exec -T web2 nft list set ip crowdsec crowdsec-blacklists-crowdsec | grep -q 10.88.0.66 && ok "IP có trong nftables set của web2" || ko "nft set web2"
$LAB reset >/dev/null 2>&1

step "3. Giới hạn tốc độ"
echo "    (chờ 65s hết blackhole)"; sleep 65
access attacker web1 || ko "attacker vẫn đang bị chặn trước khi flood (reset thất bại?)"
$LAB attack flood web1 10 >/dev/null 2>&1
sleep 5
cs cscli decisions list -o raw | grep -q 'lab/http-flood' && ok "lab/http-flood sinh decision" || ko "3: không có decision rate-limit"
cs cscli decisions list -o raw | grep 'lab/http-flood' | grep -qE ',(1m|2m|[0-9]+s)' && ok "thời hạn ban ngắn (≤2m)" || echo "    (không đọc được thời hạn ban)"
$LAB reset >/dev/null 2>&1

step "2. Dò quét"
echo "    (chờ 65s hết blackhole)"; sleep 65
$LAB attack scan web2 >/dev/null 2>&1
sleep 5
n=$(cs cscli alerts list -o raw --since 5m | grep -cE 'http-|appsec|anomaly score|CVE')
[ "$n" -ge 1 ] && ok "phát hiện dò quét ($n alert HTTP/AppSec)" || ko "2: không phát hiện dò quét"
$LAB reset >/dev/null 2>&1

step "5. Blocklist chia sẻ"
$LAB blocklist >/dev/null 2>&1
access attacker2 web1 && ko "attacker2 vẫn vào được" || ok "attacker2 bị chặn trước khi tấn công"

step "6. Whitelist"
docker compose exec -T admin /opt/attack/http-flood.sh web1 6 >/dev/null 2>&1
sleep 4
access admin web1 && ok "admin không bị chặn sau khi flood" || ko "admin bị chặn"

step "7. AppSec (WAF inline)"
$LAB reset >/dev/null 2>&1
echo "    (chờ 65s hết blackhole)"; sleep 65
n=$(docker compose exec -T attacker /opt/attack/web-attacks.sh web1 | grep -c 'HTTP 403')
[ "$n" -ge 7 ] && ok "web1 chặn $n/8 payload ngay request đầu" || ko "7: AppSec chỉ chặn $n/8"
docker compose exec -T admin curl -s -o /dev/null -w '%{http_code}' http://web1/ | grep -q 200 && ok "request hợp lệ vẫn qua" || ko "7: request hợp lệ bị chặn"

step "8. Fail2ban đối chứng (web3)"
sleep 15   # đợi agent đẩy hết alert AppSec của bước 7 lên LAPI rồi mới gỡ chặn
$LAB reset >/dev/null 2>&1
docker compose exec -T attacker /opt/attack/ssh-bruteforce.sh web3 admin 25 >/dev/null 2>&1
docker compose exec -T web3 fail2ban-client status sshd | grep -q '10.88.0.66' && ok "Fail2ban chặn brute force trên web3" || ko "8: Fail2ban không chặn"
access attacker web1 && ok "Fail2ban không chia sẻ: attacker vẫn vào được web1" || ko "8: web1 bị ảnh hưởng"
n=$(docker compose exec -T attacker /opt/attack/web-attacks.sh web3 | grep -c 'HTTP 403')
[ "$n" -eq 0 ] && ok "web3 không có WAF: 0/8 payload bị chặn" || echo "    (web3 chặn $n payload)"

step "9. Xuất alert cho SIEM"
n=$(cs sh -c 'wc -l < /var/log/crowdsec-alerts/alerts.json' 2>/dev/null || echo 0)
[ "${n:-0}" -ge 1 ] && ok "alerts.json có $n dòng JSON" || ko "9: không có alert trong file JSON"

step "10. Brute force đăng nhập web (limit_req + lab/http-auth-bf)"
$LAB reset >/dev/null 2>&1
echo "    (chờ 65s hết blackhole)"; sleep 65
out=$($LAB attack webbf web1 25 2>&1)
echo "$out" | grep -q 'KẾT QUẢ: mật khẩu' && ko "10: brute force web tìm ra mật khẩu" || ok "brute force web không tìm ra mật khẩu"
sleep 3
cs cscli alerts list -o raw --since 2m | grep -q 'lab/http-auth-bf' && ok "lab/http-auth-bf sinh alert" || ko "10: không có alert lab/http-auth-bf"

step "11. web2: pam_faillock + AllowUsers (TCVN 5.5.2.2(a), 5.12.2.5)"
$LAB reset >/dev/null 2>&1
echo "    (chờ 65s hết blackhole)"; sleep 65
out=$($LAB harden 2>&1)
[ "$(echo "$out" | grep -c "student@web2  mật khẩu 'N3xtGen-Lab#2026' : bị từ chối")" -ge 2 ] && ok "faillock: tài khoản bị khóa, mật khẩu đúng cũng bị từ chối" || ko "11: faillock không khóa tài khoản"
echo "$out" | grep -q "attacker  -> admin@web2  mật khẩu 'qwerty@123'       : bị từ chối" && ok "AllowUsers: attacker có đúng mật khẩu admin vẫn bị từ chối" || ko "11: AllowUsers không hiệu lực"
echo "$out" | grep -q "admin     -> admin@web2  mật khẩu 'qwerty@123'       : ĐĂNG NHẬP THÀNH CÔNG" && ok "máy quản trị vẫn đăng nhập được" || ko "11: máy quản trị bị chặn"

step "12. Quét cổng TCP SYN (log tường lửa + iptables-scan-multi_ports)"
$LAB reset >/dev/null 2>&1
echo "    (chờ 65s hết blackhole)"; sleep 65
$LAB attack portscan web1 >/dev/null 2>&1
sleep 3
cs cscli alerts list -o raw --since 3m | grep -q 'iptables-scan-multi_ports' && ok "phát hiện quét cổng SYN" || ko "12: không phát hiện quét cổng"
access attacker web1 && ko "12: attacker vẫn vào được sau khi quét cổng" || ok "attacker bị chặn sau khi quét cổng"

step "13. Tấn công đa giai đoạn 'chậm & lén' (correlation lab/multi-stage-attacker)"
# Scenario tương quan cần leaky bucket sạch: các bước trước đã đổ sự kiện vào bucket
# ssh-bf/iptables-scan của cùng IP, mà 'reset' chỉ xoá decision chứ không xoá bucket
# in-memory. Restart crowdsec để xoá bucket (giống khi chạy demo từ 'up' mới).
docker compose restart crowdsec >/dev/null 2>&1
for _ in $(seq 1 20); do cs cscli lapi status >/dev/null 2>&1 && break; sleep 4; done
cs cscli decisions delete --all >/dev/null 2>&1
cs cscli alerts delete --all >/dev/null 2>&1
docker compose exec -T web1 nft flush set ip crowdsec crowdsec-blacklists-crowdsec 2>/dev/null || true
docker compose exec -T web2 nft flush set ip crowdsec crowdsec-blacklists-crowdsec 2>/dev/null || true
$LAB attack multi web1 >/dev/null 2>&1
sleep 3
recent=$(cs cscli alerts list -o raw --since 2m)
echo "$recent" | grep -q 'lab/multi-stage-attacker' && ok "correlation: lab/multi-stage-attacker sinh alert" || ko "13: không có alert multi-stage"
echo "$recent" | grep -qE 'ssh-bf|iptables-scan-multi_ports|http-sensitive-files|http-probing' \
  && ko "13: một scenario đơn lẻ đã bắn (đáng lẽ dưới ngưỡng)" \
  || ok "từng giai đoạn dưới ngưỡng: không scenario đơn lẻ nào bắn"
cs cscli decisions list -o raw | grep 'lab/multi-stage-attacker' | grep -qE ',(3h|4h|[0-9]{2,}m)' && ok "ban dài hơn (escalation ~4h)" || echo "    (không đọc được thời hạn ban multi-stage)"
access attacker web1 && ko "13: attacker vẫn vào được sau tấn công đa giai đoạn" || ok "attacker bị chặn sau tấn công đa giai đoạn"

$LAB reset >/dev/null 2>&1
printf '\nKết quả: %d PASS, %d FAIL\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
