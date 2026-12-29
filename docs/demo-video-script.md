# Kịch bản quay video demo (≤ 10 phút)

## Chuẩn bị

1. `./scripts/lab.sh down -v && ./scripts/lab.sh up` để số liệu sạch (thời hạn ban tăng theo số lần tái phạm, lab chạy lâu sẽ thấy ban rất dài).
2. Chạy trước `./scripts/lab.sh compare` để có bảng so sánh Fail2ban (cảnh 9 hiển thị lại bảng này).
3. Terminal cỡ chữ lớn (khoảng 110 cột), một tab Grafana http://127.0.0.1:3000 để chèn vào cảnh 11.
4. Chạy `./scripts/demo-video.sh`: mỗi cảnh tự chạy lệnh, nhấn **Enter** để sang cảnh tiếp theo sau khi thuyết minh xong.

`demo-video.sh` không phải chờ blackhole giữa các cảnh vì mỗi cảnh dùng một máy tấn công hoặc một scenario khác nhau (blackhole tính theo từng cặp scenario + IP). Phần lệnh tự chạy mất khoảng **5,5 phút** (đo bằng `AUTO=1`), còn lại khoảng 4 phút cho lời thuyết minh. Bản đầy đủ có chờ blackhole: `./scripts/demo.sh` (khoảng 15 phút).

Cách khác: `./scripts/record-video.sh` quay sẵn phần terminal thành `video/crowdsec-demo.mp4` (khoảng 5 phút 40 giây, không tiếng) kèm `video/moc-thoi-gian.txt` ghi thời điểm bắt đầu từng cảnh; nhóm thu lời thuyết minh rồi ghép bằng phần mềm dựng video. Video có thể tạm dừng hoặc làm chậm ở những cảnh cần giải thích lâu.

## Các cảnh

| # | Thời gian (gợi ý) | Cảnh | Lệnh tự chạy | Điểm cần nói |
|---|---|---|---|---|
| 0 | 0:00–0:30 | Giới thiệu lab | container, bouncer | 3 máy chủ: web1, web2 dùng CrowdSec (web2 thêm faillock), web3 dùng Fail2ban đối chứng; mạng cô lập |
| 1 | 0:30–1:30 | Brute force khi **chưa chặn** | `simulation on`, attacker2 brute force | Tìm ra mật khẩu ở lần thử #45; CrowdSec vẫn phát hiện (alert `(simul)ban`) |
| 2 | 1:30–2:20 | Brute force khi **có CrowdSec** | attacker brute force 15s, nftables set, `check` | Khoảng 8 lần sai rồi bị DROP, Accepted 0; **web2 cũng chặn** dù không bị tấn công (chia sẻ qua LAPI) |
| 3 | 2:20–3:00 | **WAF inline (AppSec)** | 8 payload vào web1 rồi web3 | web1: 8/8 bị 403 ngay request đầu; web3: lọt hết |
| 4 | 3:00–3:45 | **Giới hạn tốc độ** | máy user flood 8s; `connlimit` | Scenario tự viết `lab/http-flood` (leaky bucket 100, rò 10/s) ban 2 phút; limit_conn 30: 80 kết nối thì khoảng 500/600 bị 503 |
| 5 | 3:45–4:25 | **Quét cổng SYN** | nmap -sS 15s | Không có log ứng dụng, nên tường lửa log gói SYN bị drop; `iptables-scan-multi_ports` chặn sau vài giây |
| 6 | 4:25–4:55 | **Dò quét HTTP** | attacker2 dò 26 đường dẫn nhạy cảm | AppSec trả 403, IP bị ban |
| 7 | 4:55–5:30 | **Brute force đăng nhập web** | brute force `/admin/` 12s | `limit_req` trả 429 làm chậm; scenario tự viết `lab/http-auth-bf` chặn IP; không tìm ra mật khẩu |
| 8 | 5:30–6:00 | **Blocklist chia sẻ + whitelist** | `blocklist`, `check attacker2 admin` | attacker2 bị chặn trước khi tấn công; admin không bao giờ bị chặn |
| 9 | 6:00–6:50 | **So sánh Fail2ban** | brute force web3, `f2b`, `check`, bảng so sánh | Fail2ban chặn được nhưng chỉ trên web3; số liệu đo 10 lần (CrowdSec 7,2 ± 1,6 lần sai, Fail2ban 11,6 ± 1,2) |
| 10 | 6:50–8:20 | **TCVN trên web2** | `harden` | 5 lần sai rải qua 3 IP thì faillock khóa tài khoản (5.5.2.2(a)); attacker có đúng mật khẩu admin vẫn bị từ chối (5.12.2.5). Cảnh có 40s chờ: dùng để giải thích, hoặc cắt khi dựng |
| 11 | 8:20–9:30 | **Giám sát, SIEM, hạn chế** | `notify`, `capi status`; chuyển sang Grafana | Alert xuất JSON cho Wazuh; dashboard; nêu nhanh hạn chế: độ trễ, phụ thuộc log, chặn theo IP, chặn oan khi gõ sai SSH 2 lần |

## Lưu ý

- Lệnh `capi status` đã được lọc để không lộ tên đăng nhập CAPI của máy.
- Nếu một cảnh cho kết quả khác (máy chậm, mạng chậm), chạy `./scripts/lab.sh reset`, đợi 1 phút rồi chạy lại riêng cảnh đó bằng lệnh tương ứng trong `./scripts/lab.sh help`.
