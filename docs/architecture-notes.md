# Ghi chú kỹ thuật: kiến trúc và nguyên lý CrowdSec

Tài liệu tham khảo cho nhóm (dạng ghi chú, không phải văn bản báo cáo). Nguồn chính: https://docs.crowdsec.net

## 1. Các thành phần

| Thành phần | Chức năng | Trong lab |
|---|---|---|
| **Security Engine – Log Processor (agent)** | Đọc log (acquisition), parse, đưa sự kiện vào scenario, sinh alert | container `crowdsec` |
| **AppSec Component (WAF)** | Nhận request từ bouncer lớp HTTP, so khớp với luật (OWASP CRS, virtual patching) *trước khi* ứng dụng xử lý; trả quyết định allow/block | container `crowdsec`, cổng 7422 |
| **Local API (LAPI)** | REST API; lưu alert/decision vào CSDL (SQLite mặc định, có thể dùng MySQL/PostgreSQL); áp dụng `profiles.yaml` để biến alert thành decision; phục vụ bouncer | container `crowdsec`, cổng 8080 |
| **Remediation Component (Bouncer)** | Kéo decision từ LAPI và thực thi: firewall (iptables/nftables/pf), nginx/traefik/haproxy (ban, captcha), Cloudflare... | `crowdsec-firewall-bouncer-nftables` trong web1/web2 |
| **Central API (CAPI)** | Nhận signal từ mọi instance, chấm điểm IP, phát lại **community blocklist** | Kết nối qua mạng `uplink` |
| **Hub** | Kho parser/scenario/collection/postoverflow cộng đồng | `COLLECTIONS=...` |
| **Console** (app.crowdsec.net) | Giao diện web quản lý nhiều instance, blocklist bổ sung | Không bắt buộc (`cscli console enroll`) |
| **cscli** | CLI quản trị | `./scripts/lab.sh` gọi `cscli` |

## 2. Pipeline xử lý một dòng log

1. **Acquisition** (`acquis.yaml`): file, journald, syslog, docker, kafka, cloudwatch... gán `labels.type`.
2. **Parser stage s00-raw**: tách khung log (vd. `syslog-logs` lấy program, timestamp).
3. **Parser stage s01-parse**: parser theo ứng dụng (`sshd-logs`, `nginx-logs`), dùng grok để trích `source_ip`, `user`, `http_status`, `http_path`...
4. **Parser stage s02-enrich**: làm giàu thông tin (GeoIP, rDNS, dateparse) và **whitelist** (event bị loại nếu khớp).
5. **Scenario** (leaky bucket), xem mục 3. Tràn bucket thì sinh **alert**.
6. **Postoverflow** (whitelist sau khi tràn, vd. rDNS).
7. LAPI áp dụng **profiles** để ra **decision** (`ban` / `captcha` / ..., thời hạn, scope Ip/Range).
8. **Bouncer** kéo decision (chế độ stream: lần đầu lấy toàn bộ, sau đó chỉ lấy thay đổi) và áp dụng: trong lab là thêm IP vào nftables set `crowdsec-blacklists-crowdsec`, chain hook `input`, policy `drop`.

## 3. Leaky bucket

Mỗi khóa `groupby` (thường là IP nguồn) có một "xô" riêng:
- `capacity`: số sự kiện tối đa trong xô.
- `leakspeed`: tốc độ rò (mỗi khoảng thời gian rò 1 sự kiện).
- Sự kiện đổ vào nhanh hơn tốc độ rò thì xô **tràn (overflow)** và sinh alert.
- `blackhole`: sau khi tràn, bỏ qua IP đó trong khoảng thời gian này để tránh alert trùng (quan sát trong lab: chạy flood ngay sau một lần tràn thì không sinh alert mới).
- Các loại khác: `trigger` (1 sự kiện là đủ, vd. khai thác CVE), `counter`, `conditional`, `bayesian`; `distinct` (đếm giá trị khác nhau, vd. user-enum).

Ví dụ scenario `crowdsecurity/ssh-bf`: capacity 5, leakspeed 10s, nghĩa là khoảng hơn 5 lần sai trong thời gian ngắn thì tràn.
Scenario tự viết `lab/http-flood`: capacity 100, leakspeed 100ms, tức cho phép burst 100 request, duy trì 10 req/s.
Scenario tự viết `lab/multi-stage-attacker` (correlation): gom theo IP nguồn, dùng `distinct` đếm số **loại giai đoạn** khác nhau (recon `iptables_drop` / brute force `ssh_failed-auth` / web `http_access-log` 401·403·404); capacity 2 nên giai đoạn khác loại thứ 3 làm tràn xô. Bắt kẻ tấn công đi "chậm & lén" một IP mà mỗi tầng đều dưới ngưỡng. Profile `multi_stage_remediation` (đặt trước profile mặc định) cấm 4 giờ.

## 4. Simulation mode

`cscli simulation enable --global` (hoặc theo từng scenario): vẫn sinh alert nhưng decision được đánh dấu `(simul)` và bouncer không áp dụng. Dùng để thử ngưỡng trước khi bật chặn thật, và là cách lab tạo trạng thái "chưa có bảo vệ" để so sánh.

## 5. So sánh

| Tiêu chí | **CrowdSec** | **Fail2ban** (truyền thống) | **iptables/nftables rate-limit** | **Giải pháp thương mại** (Cloudflare WAF/Bot Mgmt, Imperva, F5, NGFW/IPS) |
|---|---|---|---|---|
| Mô hình | Tách phát hiện (agent) và thực thi (bouncer), qua API | Một tiến trình: regex log rồi chạy lệnh ban | Quy tắc tĩnh trong kernel | Dịch vụ/thiết bị đóng gói |
| Phát hiện | Scenario có trạng thái (leaky bucket, distinct, bayesian), nhiều giai đoạn parse | Đếm regex khớp trong `findtime` | Chỉ đếm gói/kết nối, không hiểu ứng dụng | Chữ ký + ML + threat intel riêng |
| Phân tán | Nhiều agent và nhiều bouncer dùng chung LAPI; 1 máy phát hiện thì mọi máy cùng chặn | Mỗi máy độc lập | Mỗi máy độc lập | Tập trung ở biên |
| Threat intel | Community blocklist (crowdsourced) | Không | Không | Có (độc quyền) |
| Biện pháp | Ban, captcha, tùy chỉnh; ở nhiều lớp (firewall, web server, CDN) | Ban bằng firewall | Drop/limit | Block, challenge, rate-limit |
| Hiệu năng | Viết bằng Go, parse nhanh, set nftables/ipset | Python, chạy chậm khi log lớn | Rất nhanh | Phần cứng/edge |
| Chi phí | Mã nguồn mở (MIT); console/blocklist nâng cao trả phí | Miễn phí | Miễn phí | Đắt, theo băng thông/thiết bị |
| Hạn chế | Dựa trên log, có độ trễ, chặn theo IP | Như CrowdSec, thêm không có threat intel | Không phân biệt hành vi hợp lệ / tấn công | Phụ thuộc nhà cung cấp, dữ liệu đi qua bên thứ ba |

## 6. Số liệu đo được trong lab (CrowdSec v1.8.2, bouncer v0.0.38, macOS arm64)

| Phép đo | Kết quả |
|---|---|
| Brute force SSH, simulation (không chặn) | Tìm được mật khẩu ở lần thử thứ 45 (khoảng 30s), `Accepted: 1` |
| Brute force SSH, chặn thật | 10 lần đo: **7,2 ± 1,6** lần sai lọt qua, bị chặn sau **9,0 ± 1,3 s**, 0/10 lần tìm ra mật khẩu (`docs/bruteforce-stats.md`). Mỗi lần SSH sai sinh 3 dòng log nên xô ssh-bf (5) tràn sau khoảng 2 lần sai |
| Brute force đăng nhập web (`/admin/`) | nginx `limit_req` 2 req/s + `lab/http-auth-bf`: khoảng 10 lần sai rồi IP bị DROP, không tìm ra mật khẩu |
| Khóa tài khoản (web2, `pam_faillock`) | 5 lần sai rải qua 3 IP: tài khoản bị khóa, mật khẩu đúng cũng bị từ chối |
| Tấn công đa giai đoạn "chậm & lén" (`attack multi`) | 8 cổng + 1 SSH sai + 3 web probe (mỗi tầng dưới ngưỡng): **không** scenario đơn lẻ nào bắn; chỉ `lab/multi-stage-attacker` (3 giai đoạn khác loại) sinh alert → cấm **4 giờ** |
| Chặn nhầm (`docs/false-positive-results.md`) | Duyệt web, tải trang nhiều tài nguyên, gõ sai SSH 1 lần: không bị chặn. Gõ sai SSH 2 lần liên tiếp: **bị chặn oan**. Ngưỡng tốc độ khớp công thức 100/(R−10) |
| Thời gian từ khi bắt đầu flood tới khi bị chặn | khoảng **3 giây** (khoảng 1300 request lọt qua) |
| Thời hạn ban rate-limit / brute force | 2m / 15m, tái phạm tăng dần (lần sau 30m, 45m...) |
| Lan truyền chặn sang server thứ 2 | Ngay chu kỳ kéo kế tiếp của bouncer (≤ 2s) |
| Admin (whitelist) flood khoảng 7000 request | Không bị chặn |
| Tái phạm liên tiếp (log CrowdSec) | ban 15m → 30m → 45m → 60m → 75m → 90m (`duration_expr` đếm số decision trước đó) |
| AppSec: tấn công web (8 payload: SQLi, XSS, LFI, RCE, Log4Shell, CVE-2017-9841, .env) | web1: 8/8 bị 403 ngay request đầu; web3 (không AppSec): lọt hết |
| AppSec: dò quét HTTP (26 đường dẫn nhạy cảm) | 26/26 bị 403; alert chủ yếu là "anomaly score block" (CRS) thay vì các scenario đọc log (`http-sensitive-files`...), vì request đã bị chặn trước khi tới ứng dụng |
| So sánh với Fail2ban | Xem `docs/comparison-results.md`: brute force SSH tương đương (10 lần đo: CrowdSec 7,2 ± 1,6 lần lọt / 9,0 s; Fail2ban 11,6 ± 1,2 / 7,9 s); CrowdSec hơn ở chia sẻ, WAF, threat intel |
| Gỡ chặn khi tấn công chưa dừng hẳn | Tiến trình con của hydra vẫn giữ kết nối; ngay khi gỡ chặn, gói tin chờ gửi lại đi tới sshd (thêm 4 lần sai) và IP bị ban lại sau khoảng 1 phút. Bài học: gỡ chặn (unban) chỉ nên làm sau khi xác nhận nguồn tấn công đã dừng. |
