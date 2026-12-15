#!/usr/bin/env bash
# Tấn công ĐA GIAI ĐOẠN kiểu "chậm và lén" (low-and-slow).
# Mỗi giai đoạn đều CỐ Ý nằm DƯỚI ngưỡng của scenario riêng, nên không scenario
# đơn lẻ nào bắn. Chỉ scenario correlation lab/multi-stage-attacker (gom theo IP,
# đếm số LOẠI giai đoạn khác nhau) mới phát hiện được chuỗi tấn công này.
set -u
t=${1:-web1}
EN=${EN:-0}

say() { if [ "$EN" = 1 ]; then echo "$2"; else echo "$1"; fi; }

if [ "$EN" = 1 ]; then
  echo "== Multi-stage 'low-and-slow' attack on ${t} (single IP) =="
  echo "Each stage stays UNDER the threshold of its own scenario, so none of them fires."
else
  echo "== Tấn công đa giai đoạn 'chậm & lén' vào ${t} (từ một IP) =="
  echo "Mỗi giai đoạn nằm DƯỚI ngưỡng scenario riêng, nên không scenario đơn lẻ nào bắn."
fi
echo

# --- Giai đoạn 1: Recon (dò cổng, 8 cổng < ngưỡng 15 của iptables-scan-multi_ports) ---
say "[1/3] Recon: dò 8 cổng (dưới ngưỡng dò quét)" \
    "[1/3] Recon: scan 8 ports (below the port-scan threshold)"
nmap -sS -T4 -Pn -p 21,23,25,135,445,3306,3389,8081 --max-retries 1 "$t" 2>&1 | grep -E 'Nmap done' | sed 's/^/    /'

# --- Giai đoạn 2: Brute force (giữ tối thiểu, dưới ngưỡng 5 của ssh-bf) ---
say "[2/3] Brute force: đăng nhập SSH sai (giữ dưới ngưỡng brute force)" \
    "[2/3] Brute force: a failed SSH login (kept below the brute-force threshold)"
for p in wrongA; do
  r=$(sshpass -p "$p" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 admin@"$t" true 2>&1 | tail -1)
  echo "    admin@${t} '$p' -> ${r:-no connection}"
done

# --- Giai đoạn 3: Dò tệp web (3 request 401/403/404 < ngưỡng 4 của http-sensitive-files) ---
say "[3/3] Web probing: 3 đường dẫn nhạy cảm (dưới ngưỡng dò tệp web)" \
    "[3/3] Web probing: 3 sensitive paths (below the web-probing threshold)"
for u in "/admin/" "/backup.sql" "/.git/config"; do
  code=$(curl -s -o /dev/null --max-time 5 -w "%{http_code}" "http://${t}${u}" 2>/dev/null)
  echo "    GET ${u} -> HTTP ${code:-000}"
done

echo
if [ "$EN" = 1 ]; then
  echo "Done. No single scenario crossed its threshold -- but the SAME IP touched"
  echo "all three stages, so lab/multi-stage-attacker correlates them and bans the IP (4h)."
else
  echo "Xong. Không scenario đơn lẻ nào vượt ngưỡng -- nhưng CÙNG một IP đã chạm cả ba"
  echo "giai đoạn, nên lab/multi-stage-attacker tương quan lại và chặn IP (4 giờ)."
fi
