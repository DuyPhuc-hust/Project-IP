#!/usr/bin/env bash
# Đo CHẶN NHẦM: máy "user" (10.88.0.44, KHÔNG nằm trong whitelist) dùng web1 như người dùng bình thường.
# Kết quả ghi vào docs/false-positive-results.md. Thời gian chạy khoảng 10 phút.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT=docs/false-positive-results.md
U=10.88.0.44
cs()  { docker compose exec -T crowdsec "$@"; }
ux()  { docker compose exec -T user "$@"; }
banned() { cs cscli decisions list -i "$U" -o raw | tail -n +2 | grep -q . ; }
why()    { cs cscli decisions list -i "$U" -o raw | tail -n +2 | cut -d, -f4 | sort -u | paste -sd' ' -; }
unban()  { cs cscli decisions delete --ip "$U" >/dev/null 2>&1 || true; }
verdict() { if banned; then echo "BỊ CHẶN ($(why))"; else echo "không bị chặn"; fi; }
rows=()

echo "[*] Chuẩn bị: gỡ chặn $U, chờ 65s cho xô/blackhole cũ hết hiệu lực"
unban; sleep 65

echo "[*] T1: duyệt web bình thường 60s (~2 request/s, thỉnh thoảng gõ sai đường dẫn -> 404)"
ux sh -c 'for i in $(seq 1 60); do
  curl -s -o /dev/null http://web1/; curl -s -o /dev/null http://web1/index.html
  [ $((i % 12)) -eq 0 ] && curl -s -o /dev/null "http://web1/trang-khong-ton-tai-$((i/12)).html"
  sleep 1; done'
sleep 5; r=$(verdict); echo "    -> $r"
rows+=("| T1 | Duyệt web 60s, ~2 req/s, 5 lần gõ sai đường dẫn (404) | Không chặn | $r |")
unban

echo "[*] T2: tải trang nhiều tài nguyên: 3 đợt x 60 request song song, cách nhau 10s"
for k in 1 2 3; do ux sh -c 'seq 60 | xargs -P 30 -I{} curl -s -o /dev/null http://web1/'; sleep 10; done
sleep 3; r=$(verdict); echo "    -> $r"
rows+=("| T2 | 3 đợt x 60 request song song (trang có nhiều ảnh/CSS/JS) | Không chặn | $r |")
unban

echo "[*] T3a: SSH gõ sai 1 lần rồi đăng nhập đúng, lặp 2 lần cách nhau 40s"
for k in 1 2; do
  ux /opt/attack/ssh-login.sh web1 student sai-mat-khau; ux /opt/attack/ssh-login.sh web1 student 'N3xtGen-Lab#2026'
  [ $k = 1 ] && sleep 40
done
sleep 5; r=$(verdict); echo "    -> $r"
rows+=("| T3a | SSH: sai 1 lần rồi đúng, lặp lại sau 40s | Không chặn | $r |")
unban; echo "    chờ 65s"; sleep 65

echo "[*] T3b: SSH gõ sai 2 lần liên tiếp (2 kết nối) rồi đăng nhập đúng"
ux /opt/attack/ssh-login.sh web1 student sai-1; ux /opt/attack/ssh-login.sh web1 student sai-2
ux /opt/attack/ssh-login.sh web1 student 'N3xtGen-Lab#2026'
sleep 5; r=$(verdict); echo "    -> $r"
rows+=("| T3b | SSH: sai 2 lần liên tiếp (2 kết nối riêng) rồi đúng | Không chặn | $r |")
unban; echo "    chờ 65s"; sleep 65

echo "[*] T4: quét ngưỡng tốc độ (lab/http-flood: capacity 100, rò 10 req/s)"
trows=()
for R in 5 9 15 20 30; do
  if [ "$R" -le 10 ]; then pred="không bị chặn"; else pred="sau ~$(( 100 / (R - 10) ))s"; fi
  out=$(ux /opt/attack/rate-client.sh web1 "$R" 30)
  first=$(echo "$out" | awk '$3>0{print $1; exit}')
  sleep 3
  if banned; then obs="bị chặn ở giây thứ ${first:-?} ($(why))"; else obs="không bị chặn"; fi
  echo "    $R req/s: dự đoán $pred, thực đo $obs"
  trows+=("| $R req/s | $pred | $obs |")
  if banned; then unban; echo "    chờ 65s"; sleep 65; else sleep 12; fi
done

cat > "$OUT" <<EOM
# Kết quả đo chặn nhầm (false positive)

Đo tự động bằng \`scripts/false-positive.sh\` lúc $(date '+%Y-%m-%d %H:%M'). Máy \`user\` (10.88.0.44) **không** nằm trong whitelist, truy cập web1 (CrowdSec + AppSec).

## Hành vi của người dùng hợp lệ

| # | Hành vi | Mong đợi | Kết quả |
|---|---|---|---|
$(printf '%s\n' "${rows[@]}")

## Ngưỡng giới hạn tốc độ (scenario \`lab/http-flood\`)

Lý thuyết leaky bucket: xô chứa 100, rò 10 request/giây. Gửi đều R request/giây (R > 10) thì xô đầy sau khoảng 100 / (R − 10) giây; R ≤ 10 thì không bao giờ tràn. Mỗi mức đo trong 30 giây.

| Tốc độ gửi | Dự đoán | Thực đo |
|---|---|---|
$(printf '%s\n' "${trows[@]}")

## Nhận xét

- Mỗi lần đăng nhập SSH sai bằng một kết nối riêng sinh **3 dòng log** (pam_unix, Failed password, Connection closed), trong khi xô \`ssh-bf\` chỉ chứa 5 sự kiện. Vì vậy 2 lần sai liên tiếp đã đủ bị chặn 15 phút. Gõ sai trong cùng một phiên (ssh hỏi lại mật khẩu) thì ít sự kiện hơn.
- Cách giảm chặn nhầm: whitelist dải IP văn phòng/VPN, dùng khóa SSH thay mật khẩu, chạy simulation mode trước khi bật chặn, hoặc viết scenario riêng với capacity lớn hơn.
- Ngưỡng 10 req/s chỉ phù hợp với trang tĩnh trong lab; hệ thống thật cần đo baseline lưu lượng (trang nhiều tài nguyên, API, crawler) trước khi đặt ngưỡng.
EOM
unban
echo "[*] Đã ghi $OUT"; cat "$OUT"
