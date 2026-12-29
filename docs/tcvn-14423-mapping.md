# Bảng đối chiếu TCVN 14423:2026 → cấu hình → bằng chứng

> Tiêu chuẩn: **TCVN 14423:2026** *"An ninh mạng"* (Quyết định 3243/QĐ-BKHCN ngày 24/7/2026), thay thế TCVN 11930:2017. Yêu cầu an toàn theo cấp độ: **cấp độ 1 = mục 3, cấp độ 2 = mục 4, cấp độ 3 = mục 5**. Lab đối chiếu theo **cấp độ 3 (mục 5)**. Số điều khoản dưới đây đã tra theo bản chính thức của tiêu chuẩn.

Cột "Yêu cầu" tóm tắt nội dung điều khoản (không trích nguyên văn). Cột "Mức" đánh giá trung thực: **Đ** = đáp ứng, **MP** = đáp ứng một phần, **K** = không đáp ứng / ngoài phạm vi CrowdSec.

Bằng chứng: chạy `./scripts/lab.sh evidence` (file lưu trong `evidence/<thời gian>/`), kèm ảnh chụp terminal và Grafana. Các file bằng chứng (`NN-*.txt`) nằm trong [`docs/evidence/`](evidence/README.md).

## 1. Hạ tầng mạng và phòng thủ (mục 5.12, 5.13)

| Điều | Yêu cầu (tóm tắt) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 5.12.2.2(a), 5.13.2.2 | Phòng chống xâm nhập, bảo vệ vùng máy chủ | CrowdSec phát hiện (log + AppSec), bouncer chặn trên mọi máy chủ; scenario correlation `lab/multi-stage-attacker` phát hiện chuỗi tấn công đa giai đoạn từ cùng một IP | `09-alerts.txt`, `14-nft-web1.txt`; `lab.sh attack multi web1` | Đ (ở mức máy chủ/ứng dụng; không phải IPS mạng inline) |
| 5.12.2.2(a) | Định kỳ cập nhật cơ sở dữ liệu dấu hiệu tấn công (signatures) | Collection từ Hub (`cscli hub update && hub upgrade`); community blocklist cập nhật tự động qua CAPI | `02-hub.txt`, `13-capi.txt` | Đ (triển khai thật nên đặt cron cho `hub upgrade`) |
| 5.12.2.2(a) | Phương án phòng chống tấn công từ chối dịch vụ | Scenario rate-limit `lab/http-flood` (ban 2m) + nginx `limit_conn` 30 kết nối/IP | KB3 (`attack flood`), `21-connlimit.txt` | MP (chỉ chống DoS lớp ứng dụng từ ít nguồn; không chống DDoS băng thông) |
| 5.12.2.4(e) | Giới hạn số kết nối đồng thời từ một địa chỉ nguồn | nginx `limit_conn per_ip 30` (`victim/nginx-site.conf`) | `lab.sh connlimit`: 80 kết nối thì ~500/600 bị trả 503 | Đ |
| 5.12.2.4(d), 5.13.2.2 | Dùng tường lửa của hệ điều hành để cấm truy cập trái phép tới máy chủ | Firewall bouncer quản lý bảng `ip crowdsec` của nftables; bảng `inet labfw` chỉ mở cổng 22/80, drop và ghi log gói tới cổng khác | `14-nft-web1.txt`, `15-nft-web2.txt` | Đ |
| 5.12.2.5 | Giới hạn địa chỉ mạng được phép quản trị máy chủ từ xa | web2: `AllowUsers admin@10.88.0.5 student` (sinh trong `victim/entrypoint.sh`) | `lab.sh harden`: attacker có đúng mật khẩu `admin` vẫn bị từ chối, máy admin đăng nhập được; `28-sshd-harden-web2.txt` | Đ (ở mức máy chủ; mức mạng cần firewall biên) |

## 2. Giám sát và quản lý nhật ký (mục 5.8, 5.13)

| Điều | Yêu cầu (tóm tắt) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 5.8.2.1 | Ghi nhật ký đăng nhập, kết nối và lỗi phát sinh | rsyslog ghi `auth.log`; nginx access/error log; CrowdSec đọc tập trung (`crowdsec/acquis.yaml`) | `16-authlog-web1.txt`, `17-nginx-web1.txt`, `03-acquisition.txt` | Đ |
| 5.8.2.1, 5.13.2.4 | Nhật ký ghi hành động đối với kết nối (cho phép, ngăn chặn) | Alert/decision ghi IP, thời gian, hành động (ban); log bouncer; log firewall `labfw` | `10-decisions.txt`, `18-bouncer-log-web1.txt`, `30-portscan.txt` | MP (không ghi log từng gói bị chặn) |
| 5.8.2.1 | Lưu trữ nhật ký tập trung, tối thiểu 03 tháng | Alert/decision lưu tập trung trong CSDL LAPI, `max_age: 90d` (`crowdsec/config.yaml.local`) | `20-db-retention.txt` | MP (đáp ứng với dữ liệu CrowdSec; log gốc máy chủ cần SIEM để lưu 3 tháng) |
| 5.13.2.1 | Giám sát, phát hiện và cảnh báo sự cố an toàn thông tin | Alert CrowdSec; dashboard Grafana; notification plugin (JSON; mẫu Telegram); alert xuất cho SIEM | Grafana; `25-alerts-json.txt`; `lab.sh alerts`, `lab.sh notify` | MP (lab cung cấp công cụ; quy trình là văn bản do tổ chức ban hành) |

## 3. Quản lý tài khoản và cấu hình an toàn (mục 5.5)

| Điều | Yêu cầu (tóm tắt) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 5.5.2.2(a) | Hạn chế số lần đăng nhập sai trong khoảng thời gian nhất định | Theo IP: `crowdsecurity/ssh-bf` (xô 5, rò 10s; mỗi lần SSH sai sinh 3 dòng log nên thực tế ~2 lần sai), `ssh-slow-bf`; ban 15m, tái phạm tăng dần. Theo tài khoản (web2): `pam_faillock` `deny = 5` | KB1a (simulation: tìm ra mật khẩu ở lần #45) so với KB1b (Accepted 0); `lab.sh harden` | Đ (web2: kết hợp IP + tài khoản); MP trên web1 (chỉ theo IP) |
| 5.5.2.2(a) | Vô hiệu hóa tài khoản khi đăng nhập sai vượt số lần quy định | web2 (`HARDEN=1`): `pam_faillock` khóa tài khoản sau 5 lần sai trong 15 phút, tự mở sau 10 phút | `lab.sh harden`: kẻ tấn công rải 5 lần thử qua 3 IP (dưới ngưỡng ssh-bf), tài khoản `student` bị khóa, mật khẩu đúng cũng bị từ chối; `27-faillock-web2.txt` | Đ (lưu ý: kẻ tấn công có thể cố tình khóa tài khoản người khác) |

## 4. Phát triển ứng dụng an toàn (mục 5.17)

| Điều | Yêu cầu (tóm tắt) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 5.17.2.3 | Ứng dụng hạn chế số lần đăng nhập sai | Trang `/admin/` (HTTP Basic Auth): nginx `limit_req` 2 req/s (burst 5) làm chậm + scenario tự viết `lab/http-auth-bf` (5 lần 401 / rò 10s) | `lab.sh attack webbf web1`: ~10 lần sai rồi IP bị DROP, không tìm ra mật khẩu; `29-http-auth-bf.txt` | Đ (theo IP; ứng dụng thật nên khóa thêm theo tài khoản) |
| 5.17.2.3 | Kiểm tra tính hợp lệ của dữ liệu đầu vào trước khi xử lý | AppSec (OWASP CRS inband, 219 luật) kiểm tra mọi request trước khi tới ứng dụng | `22-appsec-web1.txt`; KB9: request hợp lệ thì 200, payload độc hại thì 403 | Đ (ở lớp WAF; không thay thế việc kiểm tra trong mã nguồn) |
| 5.12.2.2(a), 5.17.2.3 | Chống các dạng tấn công phổ biến: SQLi, OS command injection, RFI, LFI, XPath, XSS, CSRF | CrowdSec AppSec qua nginx bouncer (collections `appsec-crs-inband`, `appsec-virtual-patching`, `appsec-generic-rules`) | `attack web web1`: SQLi ×2, XSS, LFI, command injection, Log4Shell, CVE-2017-9841, `.env` đều **403** (8/8); `23-no-appsec-web3.txt` (không AppSec: lọt hết) | Đ cho SQLi, OS command injection, LFI, XSS (đã kiểm chứng); RFI, XPath có trong CRS nhưng chưa kiểm thử; **CSRF: K** (WAF không chống được CSRF) |

## 5. Ứng phó sự cố (mục 5.16)

| Điều | Yêu cầu (tóm tắt) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 5.16.2.3 | Cơ chế phối hợp với bên ngoài khi xử lý sự cố | Chia sẻ signal và nhận community blocklist (CAPI); nhập blocklist chia sẻ (`cscli decisions import`) | KB5 (attacker2 bị chặn trước); `13-capi.txt` | MP |

## 6. Tổng kết

- **Đáp ứng tốt:** phòng chống xâm nhập và cập nhật dấu hiệu (5.12.2.2(a), 5.13.2.2), tường lửa máy chủ (5.12.2.4(d), 5.13.2.2), giới hạn kết nối đồng thời (5.12.2.4(e)), kiểm tra đầu vào và chống tấn công ứng dụng phổ biến (5.17.2.3), hạn chế đăng nhập sai (5.5.2.2(a)), giới hạn địa chỉ quản trị từ xa (5.12.2.5), ghi nhật ký đăng nhập/lỗi (5.8.2.1).
- **Đáp ứng một phần:** lưu nhật ký tập trung 3 tháng (5.8.2.1 — mới áp dụng cho dữ liệu CrowdSec), giám sát và cảnh báo sự cố (5.13.2.1 — công cụ có, quy trình chưa có), phối hợp xử lý sự cố (5.16.2.3).
- **Không đáp ứng / ngoài phạm vi:** CSRF, phân vùng mạng đầy đủ, giới hạn địa chỉ quản trị ở mức mạng. Các mục này cần firewall biên (OPNsense) và SIEM (Wazuh), tức các đề tài của nhóm khác.
- **Điểm rút ra:** CrowdSec chặn theo IP, `pam_faillock` khóa theo tài khoản; hai lớp hoạt động ở mức khác nhau. Kẻ tấn công đi chậm và luân phiên IP có thể lọt qua ngưỡng `ssh-bf`, nhưng vẫn bị faillock khóa tài khoản (và sau đó bị `ssh-slow-bf` chặn IP).
