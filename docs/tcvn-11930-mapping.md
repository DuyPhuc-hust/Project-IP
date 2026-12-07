# Bảng đối chiếu TCVN 11930:2017 → cấu hình → bằng chứng

Nguồn: TCVN 11930:2017 *Công nghệ thông tin – Các kỹ thuật an toàn – Yêu cầu cơ bản về an toàn hệ thống thông tin theo cấp độ* (xuất bản lần 1). **Mục 6 là cấp độ 2, mục 7 là cấp độ 3.** Cột "Yêu cầu" trích gần nguyên văn từ tiêu chuẩn. Khi đưa vào báo cáo, nhóm nên mở bản gốc để kiểm tra lại câu chữ.

Bằng chứng: chạy `./scripts/lab.sh evidence` (file lưu trong `evidence/<thời gian>/`), kèm ảnh chụp terminal và Grafana. Cột "Mức" đánh giá trung thực: **Đ** = đáp ứng, **MP** = đáp ứng một phần, **K** = không đáp ứng / ngoài phạm vi CrowdSec.

## 1. Bảo đảm an toàn mạng (6.2.1 / 7.2.1)

| Mục | Yêu cầu (trích) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 6.2.1.1(b), 7.2.1.1(b) | "Có phương án quản lý truy cập giữa các vùng mạng và **phòng chống xâm nhập**" | Mạng `lab` (`internal: true`) tách khỏi Internet; CrowdSec + bouncer làm lớp phòng chống xâm nhập cho vùng máy chủ | `docker-compose.yml`; `docker network inspect crowdsec-lab_lab` | MP (lab không mô phỏng đủ các vùng DMZ/nội bộ/quản trị, việc này cần firewall như OPNsense) |
| 7.2.1.1(b) | "Có phương án **phòng chống tấn công từ chối dịch vụ**" | Scenario rate-limit `lab/http-flood` (ban 2m) + nginx `limit_conn` 30 kết nối/IP | KB3 (`attack flood`), `lab.sh connlimit` | MP (chỉ chống DoS lớp ứng dụng từ ít nguồn; không chống DDoS băng thông) |
| 7.2.1.1(b) | "Có phương án **giám sát an toàn hệ thống thông tin tập trung**" | Một LAPI tập trung cho nhiều máy; Prometheus + Grafana; alert xuất JSON cho SIEM | Grafana dashboard; `lab.sh notify` | MP |
| 6.2.1.2(b), 7.2.1.2(b) | "Kiểm soát truy cập từ bên ngoài vào hệ thống theo từng dịch vụ… chặn tất cả truy cập tới các dịch vụ… không cho phép" | Firewall bouncer nftables chặn IP vi phạm; whitelist máy quản trị | `14-nft-web1.txt`; `lab.sh check` (attacker BỊ CHẶN, admin MỞ) | MP (bouncer chặn IP độc hại, không thay thế chính sách allow-list theo dịch vụ) |
| 7.2.1.2(đ) | "**Giới hạn số lượng kết nối đồng thời từ một địa chỉ nguồn** và tổng số lượng kết nối đồng thời cho từng ứng dụng, dịch vụ" | nginx `limit_conn per_ip 30` (`victim/nginx-site.conf`) | `lab.sh connlimit`: 20 kết nối thì 0 lỗi; 80 kết nối thì khoảng 500/600 bị trả 503 | Đ (phần theo địa chỉ nguồn); MP (chưa giới hạn tổng) |
| 6.2.1.4(b), 7.2.1.4(b) | "Sử dụng máy chủ thời gian để đồng bộ thời gian giữa các thiết bị… tham gia hoạt động giám sát" | Mọi container dùng đồng hồ của host (Docker VM đồng bộ NTP), cùng TZ `Asia/Ho_Chi_Minh` | Timestamp khớp nhau giữa auth.log, alert, bouncer log | MP (lab không có NTP server riêng) |
| 7.2.1.4(a) | Ghi nhật ký: "thời gian kết nối; thông tin kết nối mạng (địa chỉ IP, cổng); **hành động đối với kết nối (cho phép, ngăn chặn)**…" | Alert/decision ghi IP, thời gian, hành động (ban); bộ đếm gói bị drop của nftables; log bouncer | `09-alerts.txt`, `10-decisions.txt`, `18-bouncer-log-web1.txt`, metric `fw_bouncer_dropped_packets` | MP (không ghi log từng gói bị chặn) |
| 7.2.1.4(c),(đ) | "Lưu trữ và quản lý **tập trung** nhật ký…"; "Lưu trữ nhật ký… **tối thiểu 03 tháng**" | Alert/decision lưu tập trung trong CSDL LAPI, `max_age: 90d` (`crowdsec/config.yaml.local`) | `cscli config show --key Config.DbConfig.Flush` (MaxAge 90 ngày) | MP (đáp ứng với dữ liệu của CrowdSec; log gốc của máy chủ cần SIEM để lưu 3 tháng) |
| 6.2.1.5(a), 7.2.1.5(a) | "Có phương án **phòng chống xâm nhập** để bảo vệ vùng DMZ và vùng máy chủ nội bộ" / "…các vùng mạng" | CrowdSec phát hiện (log + AppSec) và bouncer ngăn chặn trên từng máy chủ; một máy bị tấn công thì mọi máy cùng chặn | KB1b, KB2, KB4, KB9 | Đ (ở mức máy chủ/ứng dụng; không phải IPS mạng inline) |
| 6.2.1.5(b), 7.2.1.5(b) | "**Định kỳ cập nhật cơ sở dữ liệu dấu hiệu** phát hiện tấn công mạng (Signatures)" | Collection từ Hub, cập nhật bằng `cscli hub update && cscli hub upgrade`; community blocklist cập nhật tự động qua CAPI | `02-hub.txt`, `13-capi.txt` | Đ (cần lập lịch cron cho `hub upgrade` khi triển khai thật) |

## 2. Bảo đảm an toàn máy chủ (6.2.2 / 7.2.2)

| Mục | Yêu cầu (trích) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 7.2.2.1(d) | "**Hạn chế số lần đăng nhập sai** trong khoảng thời gian nhất định với một tài khoản nhất định" | `crowdsecurity/ssh-bf` (khoảng 5 lần / leakspeed 10s), `ssh-slow-bf`, `ssh-bf_user-enum`; ban 15m, tái phạm tăng dần | KB1a (simulation: tìm ra mật khẩu ở lần #45) so với KB1b (bị chặn sau khoảng 8 lần, Accepted 0) | MP (CrowdSec đếm theo **IP nguồn**, không theo tài khoản) |
| 7.2.2.1(đ) | "Thiết lập cấu hình để **vô hiệu hóa tài khoản** nếu… đăng nhập sai nhiều lần vượt số lần quy định" | Không: CrowdSec chặn IP chứ không khóa tài khoản | — | K (cần `pam_faillock` trên máy chủ) |
| 7.2.2.2(d) | "**Giới hạn địa chỉ mạng** được phép truy cập, quản trị máy chủ từ xa" | Whitelist chỉ đảm bảo admin không bị chặn; không hạn chế nguồn quản trị | — | K (cần firewall/`AllowUsers` của sshd) |
| 6.2.2.3(a) | Ghi nhật ký: "Thông tin kết nối mạng tới máy chủ (Firewall log); **Thông tin đăng nhập vào máy chủ**; Lỗi phát sinh…" | rsyslog ghi `auth.log`; nginx access/error log; CrowdSec đọc tập trung (`crowdsec/acquis.yaml`) | `16-authlog-web1.txt`, `17-nginx-web1.txt`, `12-metrics.txt` | Đ (đăng nhập, lỗi); MP (firewall log) |
| 6.2.2.3(c) / 7.2.2.3(d),(đ) | Lưu nhật ký "tối thiểu là **01 tháng**" (CĐ2) / "Quản lý và lưu trữ **tập trung**… tối thiểu **03 tháng**" (CĐ3) | Alert/decision: tập trung, 90 ngày. Log gốc: nằm trong docker volume | `config.yaml.local`, `05`/`09-*.txt` | MP |
| 6.2.2.4(b), 7.2.2.4(b) | "Sử dụng **tường lửa của hệ điều hành** và hệ thống để cấm các truy cập trái phép tới máy chủ" | Firewall bouncer quản lý bảng `ip crowdsec` của nftables trên từng máy chủ | `lab.sh nft web1` (set `crowdsec-blacklists-crowdsec`, rule `drop`) | Đ |

## 3. Bảo đảm an toàn ứng dụng (6.2.3 / 7.2.3)

| Mục | Yêu cầu (trích) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 6.2.3.1(d), 7.2.3.1(d) | "**Hạn chế số lần đăng nhập sai** trong khoảng thời gian nhất định với tài khoản nhất định" | Áp dụng cho ứng dụng có log đăng nhập (scenario `http-generic-bf`, `http-wordpress_bf`... trong `base-http-scenarios`) | (lab không có ứng dụng có form đăng nhập) | MP (cần ứng dụng thực tế để minh họa) |
| 7.2.3.2(đ) | "**Giới hạn số lượng các kết nối đồng thời** (kết nối khởi tạo và đã thiết lập) đối với các ứng dụng, dịch vụ" | nginx `limit_conn per_ip 30` + rate-limit `lab/http-flood` | `lab.sh connlimit`; KB3 | Đ |
| 6.2.3.3, 7.2.3.3 | Ghi "thông tin truy cập ứng dụng… lỗi…"; lưu 01 tháng (CĐ2) / tập trung, 03 tháng (CĐ3) | nginx access/error log; alert AppSec lưu tập trung 90 ngày; xuất JSON cho SIEM | `17-nginx-web1.txt`, `lab.sh notify` | MP |
| 6.2.3.4, 7.2.3.6(a) | "Có chức năng **kiểm tra tính hợp lệ của thông tin, dữ liệu đầu vào** trước khi xử lý" | AppSec (OWASP CRS inband, 219 luật) kiểm tra mọi request trước khi tới ứng dụng | KB9: request hợp lệ thì 200; payload độc hại thì 403 | Đ (ở lớp WAF; không thay thế việc kiểm tra trong mã nguồn) |
| **7.2.3.6(c)** | "Có phương án **bảo vệ ứng dụng chống lại những dạng tấn công phổ biến: SQL Injection, OS command injection, RFI, LFI, Xpath injection, XSS, CSRF**" | CrowdSec AppSec qua nginx bouncer (`crowdsec/acquis.d/appsec.yaml`, collections `appsec-crs-inband`, `appsec-virtual-patching`, `appsec-generic-rules`) | `attack web web1`: SQLi ×2, XSS, LFI, command injection, Log4Shell, CVE-2017-9841, `.env` đều **403** (8/8); `attack web web3` (không AppSec): lọt hết | Đ cho SQLi, OS command injection, LFI, XSS (đã kiểm chứng); RFI, Xpath có trong CRS nhưng chưa kiểm thử; **CSRF: K** (WAF không chống được CSRF) |

## 4. Yêu cầu quản lý liên quan (6.1.5 / 7.1.5)

| Mục | Yêu cầu (trích) | Cấu hình trong lab | Bằng chứng | Mức |
|---|---|---|---|---|
| 6.1.5.4(d), 7.1.5.8(d) | Quy trình quản lý sự cố gồm "**Giám sát, phát hiện và cảnh báo** sự cố an toàn thông tin" | Alert CrowdSec; dashboard Grafana; notification plugin (file JSON; mẫu Telegram) | Grafana; `lab.sh alerts`, `lab.sh notify`; `docs/integration.md` | MP (lab cung cấp công cụ; quy trình là văn bản do tổ chức ban hành) |
| 6.1.5.4(g), 7.1.5.8(g) | "**Cơ chế phối hợp** với cơ quan chức năng, các nhóm chuyên gia, bên cung cấp dịch vụ hỗ trợ trong việc xử lý…" | Chia sẻ signal và nhận community blocklist (CAPI); nhập blocklist chia sẻ (`cscli decisions import`) | KB5 (attacker2 bị chặn trước); `13-capi.txt` | MP |
| 7.1.5.6(b),(c),(h) | Giám sát: "Đối tượng giám sát bao gồm: thiết bị hệ thống, máy chủ, ứng dụng…"; "**Kết nối và gửi nhật ký** hệ thống từ đối tượng giám sát về hệ thống giám sát"; "Theo dõi, giám sát và **cảnh báo** sự cố" | Log của 2 máy chủ gửi tập trung về CrowdSec; metric về Prometheus/Grafana; alert xuất cho SIEM | `03-acquisition.txt`, Grafana, `alerts.json` | MP |
| 7.1.5.6(g) | "Đồng bộ thời gian giữa hệ thống giám sát và thiết bị được giám sát" | Dùng chung đồng hồ host, cùng TZ | Timestamp khớp nhau | MP |

## 5. Tổng kết

- **Đáp ứng tốt:** phòng chống xâm nhập và cập nhật dấu hiệu (6.2.1.5 / 7.2.1.5), tường lửa máy chủ (6.2.2.4b / 7.2.2.4b), giới hạn kết nối đồng thời (7.2.1.2đ / 7.2.3.2đ), kiểm tra đầu vào và **chống tấn công ứng dụng phổ biến (7.2.3.6c)**.
- **Đáp ứng một phần:** hạn chế đăng nhập sai (chặn theo IP chứ không theo tài khoản), lưu nhật ký tập trung 3 tháng (mới áp dụng cho dữ liệu CrowdSec), giám sát và cảnh báo (công cụ có, quy trình chưa có).
- **Không đáp ứng / ngoài phạm vi:** vô hiệu hóa tài khoản (7.2.2.1đ), giới hạn địa chỉ quản trị (7.2.2.2d), CSRF, phân vùng mạng đầy đủ. Các mục này cần kết hợp `pam_faillock`, firewall biên (OPNsense) và SIEM (Wazuh), tức các đề tài của nhóm khác.
