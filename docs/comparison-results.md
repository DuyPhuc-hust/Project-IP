# Kết quả so sánh thực đo: CrowdSec và Fail2ban

Đo tự động bằng `scripts/compare-fail2ban.sh` lúc 2026-12-07 20:35. Cùng máy chủ (image victim), cùng wordlist, cùng công cụ tấn công (4 luồng song song).

- CrowdSec: v1.8.2-3d369d64; scenario `crowdsecurity/ssh-bf` (capacity 5, leakspeed 10s), firewall bouncer nftables (đồng bộ 2s) + nginx bouncer/AppSec
- Fail2ban: Fail2Ban v1.0.2; jail `sshd` (maxretry 5, findtime 10m, bantime 15m), banaction nftables-allports

| Tiêu chí | CrowdSec (web1) | Fail2ban (web3) |
|---|---|---|
| Brute force SSH: số lần đăng nhập sai lọt tới sshd | 8 | 12 |
| Brute force SSH: đăng nhập thành công | 0 | 0 |
| Thời gian từ lúc bắt đầu tấn công tới khi bị chặn | 9s | 8s |
| Máy chủ khác có tự động chặn kẻ tấn công không | Có (web2: bị chặn) | Không (web1: vào được) |
| Tấn công web (SQLi, XSS, LFI, RCE, Log4Shell, CVE): số payload bị chặn | 8/8 (AppSec, chặn inline) | 0/8 |
| Dò quét HTTP (nmap, dò file nhạy cảm) | ≥ 50 alert (chủ yếu AppSec/CRS), request dò quét bị WAF trả 403, IP bị chặn | không phát hiện (jail mặc định chỉ có sshd) |
| Bộ nhớ | agent+LAPI: 178.6MiB; bouncer: 25MiB | fail2ban-server: 22MiB |
| Threat intelligence | Blocklist cộng đồng (CAPI) | Không |

Độ dao động qua 4 lần đo trong ngày 2026-12-07: số lần sai lọt qua là CrowdSec 8 / Fail2ban 8–12; thời gian tới khi bị chặn là CrowdSec 9–10s / Fail2ban 5–8s. Hai bên tương đương, không bên nào luôn tốt hơn.

Nhận xét cần lưu ý khi viết báo cáo:
- Với brute force SSH đơn lẻ, hai công cụ cho kết quả gần như nhau, vì cả hai đều đọc log và có ngưỡng khoảng 5 lần.
- Khác biệt nằm ở **chia sẻ** (một máy phát hiện thì mọi máy cùng chặn), **WAF inline** (AppSec), **bộ scenario có sẵn** cho HTTP, và **threat intel cộng đồng**.
- Fail2ban có thể bổ sung jail cho nginx (`nginx-botsearch`, ...) nhưng phải tự cấu hình, và vẫn không chặn inline được payload trong request.
- Fail2ban nhẹ hơn về bộ nhớ; CrowdSec tốn nhiều hơn vì chạy cả LAPI, AppSec (219 luật CRS) và dữ liệu cộng đồng.
