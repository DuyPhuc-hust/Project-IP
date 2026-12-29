# Bằng chứng cho bảng đối chiếu TCVN 14423:2026

Thu thập bằng `./scripts/lab.sh evidence` (`scripts/collect-evidence.sh`) ngày 2026-12-08, sau khi `./scripts/selftest.sh` đạt 26/26. Tên đăng nhập CAPI và API key đã được che. Bảng nftables lược bỏ phần tử của set blocklist cộng đồng (hàng nghìn IP).

| File | Nội dung | Điều khoản liên quan |
|---|---|---|
| 01-version, 02-hub | Phiên bản CrowdSec, các collection/parser/scenario đã cài | 5.12.2.2(a): cập nhật dấu hiệu |
| 03-acquisition | Nguồn log CrowdSec đọc (auth, nginx, tường lửa) | 5.13.2.1: gửi nhật ký về hệ thống giám sát |
| 04-profiles | Alert → decision (ban 2m / 15m tăng dần), xuất JSON | 5.13.2.1 |
| 05-whitelist | Whitelist máy quản trị và hạ tầng | 5.13.2.2 |
| 06-scenario-ratelimit | Scenario rate-limit tự viết `lab/http-flood` | 5.12.2.2(a): phòng chống DoS |
| 07-bouncers, 08-machines | Bouncer (nftables, nginx) đã đăng ký với LAPI | 5.13.2.1: giám sát tập trung |
| 09-alerts, 10/11-decisions | Cảnh báo và quyết định chặn (IP, thời gian, hành động) | 5.8.2.1, 5.13.2.4 |
| 12-metrics | Số dòng log đọc/parse, bucket tràn, quyết định của bouncer | 5.13.2.1 |
| 13-capi | Kết nối Central API: gửi signal, nhận blocklist cộng đồng | 5.16.2.3: phối hợp |
| 14/15-nft-web1/web2 | Bảng nftables do firewall bouncer quản lý trên từng máy | 5.12.2.4(d), 5.13.2.2: tường lửa hệ điều hành |
| 16-authlog-web1, 17-nginx-web1 | Log đăng nhập SSH và truy cập web | 5.8.2.1 |
| 18-bouncer-log-web1, 19-crowdsec-log | Log của bouncer và CrowdSec | 5.8.2.1, 5.13.2.4 |
| 20-db-retention | Lưu alert/decision 90 ngày (`max_age: 90d`) | 5.8.2.1: lưu 3 tháng |
| 21-connlimit | nginx `limit_conn` 30/IP: 20 kết nối 0 lỗi, 80 kết nối bị 503 | 5.12.2.4(e) |
| 22-appsec-web1, 23-no-appsec-web3 | 8 payload: web1 chặn 403, web3 lọt | 5.17.2.3, 5.12.2.2(a) |
| 24-fail2ban-web3 | Trạng thái Fail2ban trên máy đối chứng | So sánh giải pháp truyền thống |
| 25-alerts-json | Alert xuất JSON cho SIEM (Wazuh) | 5.13.2.1 |
| 26-nginx-site | Cấu hình nginx: `limit_conn`, `limit_req`, trang `/admin/` | 5.12.2.4(e), 5.17.2.3 |
| 27-faillock-web2 | `pam_faillock` (deny 5) và log khóa tài khoản | 5.5.2.2(a) |
| 28-sshd-harden-web2 | `AllowUsers admin@10.88.0.5` và log từ chối | 5.12.2.5 |
| 29-http-auth-bf | Scenario `lab/http-auth-bf` và alert brute force web | 5.17.2.3 |
| 30-portscan | Tường lửa `labfw`, log gói SYN bị drop, alert quét cổng | 5.12.2.4(d), 5.13.2.2, 5.12.2.2(a) |
