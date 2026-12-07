# Bằng chứng cho bảng đối chiếu TCVN 11930:2017

Thu thập bằng `./scripts/lab.sh evidence` (`scripts/collect-evidence.sh`) ngày 2026-12-08, sau khi `./scripts/selftest.sh` đạt 26/26. Tên đăng nhập CAPI và API key đã được che. Bảng nftables lược bỏ phần tử của set blocklist cộng đồng (hàng nghìn IP).

| File | Nội dung | Điều khoản liên quan |
|---|---|---|
| 01-version, 02-hub | Phiên bản CrowdSec, các collection/parser/scenario đã cài | 6.2.1.5(b), 7.2.1.5(b): cập nhật dấu hiệu |
| 03-acquisition | Nguồn log CrowdSec đọc (auth, nginx, tường lửa) | 7.1.5.6(c): gửi nhật ký về hệ thống giám sát |
| 04-profiles | Alert → decision (ban 2m / 15m tăng dần), xuất JSON | 6.1.5.4(d), 7.1.5.8(d) |
| 05-whitelist | Whitelist máy quản trị và hạ tầng | 6.2.1.2(b) |
| 06-scenario-ratelimit | Scenario rate-limit tự viết `lab/http-flood` | 7.2.1.1(b): phòng chống DoS |
| 07-bouncers, 08-machines | Bouncer (nftables, nginx) đã đăng ký với LAPI | 6.2.2.4(b), 7.2.1.1(b): giám sát tập trung |
| 09-alerts, 10/11-decisions | Cảnh báo và quyết định chặn (IP, thời gian, hành động) | 7.2.1.4(a), 6.1.5.4(d) |
| 12-metrics | Số dòng log đọc/parse, bucket tràn, quyết định của bouncer | 7.1.5.6(h) |
| 13-capi | Kết nối Central API: gửi signal, nhận blocklist cộng đồng | 6.1.5.4(g), 7.1.5.8(g): phối hợp |
| 14/15-nft-web1/web2 | Bảng nftables do firewall bouncer quản lý trên từng máy | 6.2.2.4(b): tường lửa hệ điều hành |
| 16-authlog-web1, 17-nginx-web1 | Log đăng nhập SSH và truy cập web | 6.2.2.3(a), 6.2.3.3 |
| 18-bouncer-log-web1, 19-crowdsec-log | Log của bouncer và CrowdSec | 7.2.1.4(a) |
| 20-db-retention | Lưu alert/decision 90 ngày (`max_age: 90d`) | 7.2.1.4(đ), 7.2.2.3(đ), 7.2.3.3(c): lưu 3 tháng |
| 21-connlimit | nginx `limit_conn` 30/IP: 20 kết nối 0 lỗi, 80 kết nối bị 503 | 7.2.1.2(đ), 7.2.3.2(đ) |
| 22-appsec-web1, 23-no-appsec-web3 | 8 payload: web1 chặn 403, web3 lọt | 6.2.3.4, 7.2.3.6(a),(c) |
| 24-fail2ban-web3 | Trạng thái Fail2ban trên máy đối chứng | So sánh giải pháp truyền thống |
| 25-alerts-json | Alert xuất JSON cho SIEM (Wazuh) | 7.1.5.6(b),(c) |
| 26-nginx-site | Cấu hình nginx: `limit_conn`, `limit_req`, trang `/admin/` | 7.2.1.2(đ), 7.2.3.1(d) |
| 27-faillock-web2 | `pam_faillock` (deny 5) và log khóa tài khoản | 7.2.2.1(d),(đ) |
| 28-sshd-harden-web2 | `AllowUsers admin@10.88.0.5` và log từ chối | 7.2.2.2(d) |
| 29-http-auth-bf | Scenario `lab/http-auth-bf` và alert brute force web | 6.2.3.1(d), 7.2.3.1(d) |
| 30-portscan | Tường lửa `labfw`, log gói SYN bị drop, alert quét cổng | 6.2.2.4(b), 6.2.1.5(a) |
