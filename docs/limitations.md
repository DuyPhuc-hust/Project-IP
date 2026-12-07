# Hạn chế của CrowdSec (quan sát trong lab và theo thiết kế)

| # | Hạn chế | Quan sát / nguyên nhân | Giảm thiểu |
|---|---|---|---|
| 1 | **Phát hiện sau sự kiện, có độ trễ** | CrowdSec phân tích log *sau khi* sự kiện đã xảy ra. Lab đo được: sshd vẫn nhận **6–20 lần đăng nhập sai** trước khi IP bị chặn, độ trễ gồm ghi log, đọc log, tràn bucket và chu kỳ kéo decision của bouncer (2s). Flood HTTP mất khoảng 3s, trong thời gian đó vẫn có khoảng 1300 request lọt qua. | Giảm `update_frequency`; với HTTP dùng **AppSec** (đã triển khai: chặn ngay request đầu); với SSH thì nên tắt đăng nhập bằng mật khẩu. |
| 2 | **Phụ thuộc hoàn toàn vào log** | Không có log thì không phát hiện được. Lần dựng lab đầu tiên, file log chưa tồn tại lúc CrowdSec khởi động nên CrowdSec không theo dõi, và brute force đã **thành công**. | Đảm bảo log tồn tại hoặc giám sát log nguồn; lab dùng service `log-init`. Theo dõi `cscli metrics` (Lines read/parsed). |
| 3 | **Quét cổng TCP thuần (SYN scan) không thấy được** | nmap SYN scan không để lại log ứng dụng. CrowdSec chỉ thấy được dò quét ở lớp ứng dụng (HTTP, SSH). | Bật log firewall (iptables/nftables LOG) cùng collection `crowdsecurity/iptables`, hoặc kết hợp IDS mạng (Suricata). |
| 4 | **Chặn theo IP** | Kẻ tấn công đổi IP (botnet, proxy, IPv6) thì vẫn tấn công tiếp được. Nhiều người dùng sau NAT có thể bị chặn oan cùng lúc. | Blocklist cộng đồng, chặn theo dải IP/AS, dùng CAPTCHA thay vì ban; whitelist cho NAT/proxy đã biết. |
| 5 | **Dương tính giả, đặc biệt với rate limit** | Ngưỡng `lab/http-flood` (10 req/s, burst 100) dễ chặn nhầm người dùng hợp lệ, crawler, health check, trang có nhiều tài nguyên. | Whitelist, chọn ngưỡng theo baseline thực tế, ban ngắn (2m), thử trước bằng simulation mode. |
| 6 | **Whitelist mặc định bỏ qua IP private** | `crowdsecurity/whitelists` bỏ qua 10/8, 172.16/12, 192.168/16, nên tấn công từ *bên trong* mạng nội bộ không bị phát hiện nếu giữ mặc định. | Trong mạng nội bộ cần tự tạo whitelist chi tiết (như `lab/whitelist`). |
| 7 | **Bouncer firewall chặn toàn bộ IP** | Vi phạm trên HTTP thì IP mất luôn quyền SSH và mọi dịch vụ khác trên tất cả các máy dùng chung LAPI. | Dùng bouncer lớp ứng dụng (nginx/traefik) cho từng dịch vụ; `scope`/`type` decision khác nhau. |
| 8 | **Không chống được DDoS băng thông lớn** | Bouncer chặn tại máy chủ nên gói tin vẫn tới card mạng của máy. | Chặn ở biên (CDN/Cloudflare bouncer, upstream firewall). |
| 9 | **Chia sẻ dữ liệu ra ngoài (CAPI)** | Signal gửi lên CrowdSec gồm IP tấn công, scenario và thời điểm, đây là vấn đề về quyền riêng tư và tuân thủ. Blocklist cộng đồng đầy đủ yêu cầu đăng ký Console, một số blocklist phải trả phí. | `DISABLE_ONLINE_API=true` hoặc tắt `share_*` trong console; chỉ dùng blocklist nội bộ. |
| 10 | **LAPI là điểm tập trung** | LAPI ngừng hoạt động thì bouncer giữ decision cũ nhưng không nhận decision mới. | Triển khai LAPI HA (PostgreSQL), giám sát healthcheck. |
| 11 | **Mã hóa / log thiếu thông tin** | Không thấy được payload HTTPS nếu không có log ứng dụng; log không có IP thật khi đứng sau proxy. | Cấu hình `real_ip`/X-Forwarded-For, log tại reverse proxy. |
| 12 | **AppSec: dương tính giả, hiệu năng** | OWASP CRS dễ chặn nhầm request hợp lệ có ký tự đặc biệt (form, JSON); mỗi request phải đi thêm một vòng sang CrowdSec. Nếu AppSec không phản hồi thì lab cấu hình `passthrough` (cho qua), tức là ưu tiên tính sẵn sàng hơn an toàn. | Tinh chỉnh exclusion (có sẵn plugin cho WordPress, Nextcloud...); đo độ trễ; chọn `APPSEC_FAILURE_ACTION` theo chính sách. |
| 13 | **So với Fail2ban, chống brute force đơn lẻ không tốt hơn** | Đo thực tế (`docs/comparison-results.md`): số lần thử lọt qua và thời gian chặn tương đương. | Lợi thế của CrowdSec nằm ở chia sẻ, WAF, threat intel; cần nói rõ khi so sánh. |

## Quan sát thêm khi so sánh với Fail2ban

- **Fail2ban nhớ số lần sai trong `findtime` kể cả sau khi unban**: đo ngay sau một lượt tấn công trước đó thì Fail2ban ban chỉ sau 4 lần sai thay vì 5–8 lần. Đây là hành vi có chủ đích (chống tái phạm), nhưng khi so sánh phải xóa trạng thái (`fail2ban-client reload --restart --unban sshd`) để công bằng.
- **CrowdSec có `blackhole`** (sau khi tràn xô thì bỏ qua cùng IP khoảng 1 phút), còn Fail2ban thì không. Hai cách xử lý trạng thái khác nhau nên số liệu đo liên tiếp có thể dao động.
