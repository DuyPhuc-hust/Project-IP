#!/usr/bin/env bash
# Đo lặp N lần brute force SSH trên CrowdSec (web1) và Fail2ban (web3), báo trung bình ± độ lệch chuẩn.
# Kết quả ghi vào docs/bruteforce-stats.md. Mỗi vòng khoảng 2 phút (phải chờ blackhole của CrowdSec).
set -uo pipefail
cd "$(dirname "$0")/.."
N=${1:-10}
OUT=docs/bruteforce-stats.md
RAW=$(mktemp)
cs() { docker compose exec -T crowdsec "$@"; }
to_sec() { local h m s; IFS=: read -r h m s <<<"$1"; echo $((10#$h*3600 + 10#$m*60 + 10#$s)); }

reset_all() {
  docker compose exec -T attacker sh -c 'pkill -KILL -x xargs; pkill -KILL -x sshpass; pkill -KILL -x ssh; true'
  cs cscli decisions delete --ip 10.88.0.66 >/dev/null 2>&1 || true
  docker compose exec -T web3 sh -c ': > /var/log/lab/auth.log; fail2ban-client reload --restart --unban sshd' >/dev/null 2>&1 || true
  sleep 4
}
brute() { # <target> -> "failed accepted giây_tới_khi_bị_chặn"
  local t=$1 mark out start first seg
  mark=$(docker compose exec -T "$t" sh -c 'wc -l < /var/log/lab/auth.log')
  out=$(docker compose exec -T attacker /opt/attack/ssh-bruteforce.sh "$t" admin 20)
  start=$(echo "$out" | sed -n 's/^\[\*\] \([0-9:]*\) .*/\1/p' | head -1)
  first=$(echo "$out" | sed -n 's/^\[x\] \([0-9:]*\) .*/\1/p' | head -1)
  seg=$(docker compose exec -T "$t" sh -c "tail -n +$((mark+1)) /var/log/lab/auth.log")
  local tb=NA; [ -n "$first" ] && tb=$(( $(to_sec "$first") - $(to_sec "$start") ))
  echo "$(echo "$seg" | grep -c 'Failed password') $(echo "$seg" | grep -c 'Accepted') $tb"
}

for i in $(seq 1 "$N"); do
  reset_all; echo "[*] Vòng $i/$N: chờ 65s hết blackhole"; sleep 65
  read -r f a t <<<"$(brute web1)"; echo "cs $i $f $a $t" | tee -a "$RAW"
  reset_all
  read -r f a t <<<"$(brute web3)"; echo "f2b $i $f $a $t" | tee -a "$RAW"
done
reset_all

stat() { # <tool> <cột> -> "tb ± đlc (min–max)"
  awk -v k="$1" -v c="$2" '$1==k && $c!="NA" {n++; s+=$c; ss+=$c*$c; if(n==1||$c<mn)mn=$c; if(n==1||$c>mx)mx=$c}
    END { if(!n){print "-"; exit} m=s/n; v=ss/n-m*m; if(v<0)v=0; printf "%.1f ± %.1f (%d–%d)", m, sqrt(v), mn, mx }' "$RAW"
}
succ() { awk -v k="$1" '$1==k && $4>0 {n++} END {print n+0}' "$RAW"; }

cat > "$OUT" <<EOM
# Brute force SSH: đo lặp $N lần

Đo tự động bằng \`scripts/bench-bruteforce.sh $N\` lúc $(date '+%Y-%m-%d %H:%M'). Mỗi vòng: brute force \`admin\` bằng wordlist 148 mật khẩu (mật khẩu đúng ở dòng 45), 4 luồng song song, tối đa 20 giây; giữa các vòng gỡ chặn và chờ hết blackhole.

| Chỉ số (trung bình ± độ lệch chuẩn, min–max) | CrowdSec (web1) | Fail2ban (web3) |
|---|---|---|
| Số lần đăng nhập sai lọt tới sshd | $(stat cs 3) | $(stat f2b 3) |
| Thời gian tới khi bị chặn (giây) | $(stat cs 5) | $(stat f2b 5) |
| Số vòng brute force thành công | $(succ cs)/$N | $(succ f2b)/$N |

Số liệu thô (công cụ, vòng, số lần sai, số lần thành công, giây tới khi bị chặn):

\`\`\`
$(cat "$RAW")
\`\`\`

Ghi chú: thời gian đo theo đồng hồ của máy tấn công, độ phân giải 1 giây. Số lần sai lọt qua lớn hơn ngưỡng vì 4 luồng chạy song song trong lúc log được đọc và bouncer cập nhật (chu kỳ 2 giây).
EOM
rm -f "$RAW"
echo "[*] Đã ghi $OUT"; cat "$OUT"
