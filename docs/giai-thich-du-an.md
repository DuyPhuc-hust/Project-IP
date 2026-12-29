---
title: "Giải thích toàn bộ dự án CrowdSec"
subtitle: "Thiết kế và quản trị mạng IP (IT4815E), đề tài #15. Nhóm: Nguyễn Duy Phúc, Nguyễn Công Sơn"
---

Tài liệu này để cả nhóm nắm chắc dự án trước khi trình bày và vấn đáp. Đọc theo thứ tự từ trên xuống. Phần nào có file cấu hình liên quan thì có ghi tên file, nên mở file đó ra đọc kèm.

Repo: github.com/DuyPhuc-hust/Project-IP

# 1. Bài toán

Một máy chủ mở ra Internet sẽ liên tục bị:

- **Dò quét:** quét cổng xem máy mở dịch vụ gì, dò các đường dẫn nhạy cảm như `/.env` hay `/wp-admin`.
- **Brute force:** thử hàng nghìn mật khẩu SSH hoặc mật khẩu trang đăng nhập.
- **Flood:** gửi request dồn dập làm máy chủ quá tải.
- **Tấn công ứng dụng web:** gửi payload SQLi, XSS hoặc Log4Shell.

Cách truyền thống là **Fail2ban**: đọc log, thấy một IP sai mật khẩu nhiều lần thì chặn IP đó bằng iptables. Fail2ban có hai giới hạn:

1. Mỗi máy tự lo phần mình. Máy A phát hiện kẻ tấn công thì máy B vẫn không biết.
2. Nó chỉ phản ứng sau khi đã có log, tức là request độc đầu tiên đã lọt vào rồi.

CrowdSec được làm ra để giải quyết hai điểm này.

# 2. CrowdSec là gì: tách "phát hiện" khỏi "chặn"

Ý tưởng cốt lõi là chia hệ thống thành nhiều phần độc lập:

| Thành phần | Việc | Ví dụ đời thường |
|---|---|---|
| **Agent** | Đọc log, phân tích, phát hiện hành vi xấu | Camera và người trực camera |
| **LAPI** (Local API) | Lưu alert (cảnh báo) và decision (quyết định chặn ai, chặn bao lâu) | Sổ đen trung tâm |
| **Bouncer** | Hỏi LAPI định kỳ rồi thực thi việc chặn | Bảo vệ đứng cửa |
| **AppSec** | WAF: soi từng request trước khi nó được xử lý | Máy soi hành lý |
| **CAPI** (Central API) | Chia sẻ IP xấu với cộng đồng CrowdSec toàn cầu | Sổ đen chung của cả khu phố |

Vì phát hiện và chặn tách nhau, **một agent phát hiện thì mọi bouncer đều chặn**. Đây là lý do có kịch bản "chia sẻ blocklist".

# 3. Đường đi của một cuộc tấn công (phần quan trọng nhất)

Ví dụ: attacker (10.88.0.66) brute force SSH vào web1.

**Bước 1: Log.** Mỗi lần sai mật khẩu, sshd trên web1 ghi vào `auth.log`. rsyslog đưa file này ra một Docker volume dùng chung, nhờ đó container crowdsec đọc được.

**Bước 2: Acquisition, tức nguồn log** (`crowdsec/acquis.yaml`). File này khai báo CrowdSec đọc những file nào và gắn nhãn loại log:

```
/var/log/web*/auth.log, /var/log/web*/fw.log          -> type: syslog
/var/log/web*/nginx-access.log, nginx-error.log      -> type: nginx
```

**Bước 3: Parser, tức phân tích từng dòng log.** Có 3 tầng:

- **s00-raw:** tách khung syslog (thời gian, tên máy, chương trình).
- **s01-parse:** hiểu nội dung. Ví dụ từ dòng `Failed password for admin from 10.88.0.66` rút ra `source_ip=10.88.0.66` và `log_type=ssh_failed-auth`.
- **s02-enrich:** làm giàu dữ liệu và **lọc whitelist** (`crowdsec/parsers/s02-enrich/lab-whitelist.yaml`). Sự kiện đến từ admin (.5) hoặc các máy hạ tầng bị bỏ ở tầng này, nên các máy đó không bao giờ bị chặn.

> **Câu hay bị hỏi:** vì sao tắt `crowdsecurity/whitelists` mặc định? Vì parser mặc định bỏ qua **mọi IP private** (10.x, 192.168.x), mà lab toàn IP private. Để nguyên thì CrowdSec không phát hiện được gì, nên lab thay bằng whitelist riêng. Khi triển khai thật trên Internet thì nên giữ parser mặc định.

**Bước 4: Scenario, tức kịch bản phát hiện, dùng thuật toán leaky bucket.** Xem mục 4. Với SSH, lab dùng scenario `crowdsecurity/ssh-bf` có sẵn trên Hub: xô chứa 5 sự kiện, rò 1 sự kiện mỗi 10 giây. Xô tràn thì sinh **alert**.

**Bước 5: Profile, tức biến alert thành decision** (`crowdsec/profiles.yaml`). Profile được đọc từ trên xuống, gặp profile đầu tiên khớp thì dừng:

- Alert từ `lab/http-flood` → cấm 2 phút (chặn ngắn hạn cho flood).
- Alert từ `lab/multi-stage-attacker` (tấn công đa giai đoạn) → cấm 4 giờ (tin cậy cao nhất; đặt trước profile mặc định).
- Mọi alert khác theo IP → cấm `(số lần đã bị cấm + 1) × 15` phút. Tức là lần đầu 15 phút, tái phạm 30 phút, rồi 45 phút. Đó là dòng `duration_expr`.
- Profile cũng gửi alert ra file JSON (`notifications`) để đưa vào SIEM như Wazuh.

**Bước 6: Bouncer thực thi** (`victim/bouncer.yaml.tpl`). Mỗi web server chạy hai bouncer:

- **Firewall bouncer (lớp mạng, L3):** cứ 2 giây hỏi LAPI một lần (`update_frequency: 2s`, mặc định là 10 giây), nạp IP bị cấm vào một nftables set. Gói tin từ IP đó bị **DROP** ở mức kernel, nên kẻ tấn công chỉ thấy timeout. Bảng `crowdsec` có priority -10, nghĩa là nó chạy trước tường lửa thường.
- **Nginx bouncer (lớp ứng dụng, L7):** kiểm tra IP của từng request HTTP, đồng thời gửi request đó sang AppSec soi nội dung.

Tóm gọn cả chuỗi:

> **log → acquisition → parser (s00 → s01 → s02 whitelist) → scenario (leaky bucket) → alert → profile → decision (LAPI) → bouncer → nftables DROP hoặc 403**

# 4. Leaky bucket (xô rò): thuật toán phát hiện

Hình dung mỗi IP có một cái xô:

- Mỗi sự kiện khớp điều kiện (ví dụ một request) đổ thêm **1 giọt** vào xô.
- Đáy xô thủng, rò ra đều đặn với tốc độ `leakspeed`.
- Xô đầy (đạt `capacity`) thì **tràn**, sinh alert.

Ví dụ với scenario tự viết `crowdsec/scenarios/lab-http-flood.yaml`:

```
groupby: evt.Meta.source_ip   # mỗi IP một xô
capacity: 100                 # chứa 100 request
leakspeed: 100ms              # rò 1 request / 0,1 s = 10 req/s
blackhole: 1m                 # tràn xong im 1 phút, tránh báo trùng
```

Ý nghĩa:

- Cho phép **burst** tới 100 request, ví dụ khi tải một trang có nhiều ảnh.
- Tốc độ duy trì phải từ 10 req/s trở xuống. Gửi đều R req/s với R > 10 thì xô đầy sau khoảng **100 / (R - 10) giây**.
- Đo thật thì khớp: 15 req/s bị chặn ở giây 20, 20 req/s ở giây 11, 30 req/s ở giây 7. 9 req/s thì không bao giờ bị chặn.

So với cách đếm kiểu "quá N lần trong M phút" của Fail2ban, leaky bucket hiểu được cả tốc độ lẫn burst. Người dùng thật thỉnh thoảng bấm nhanh vẫn không bị chặn.

Scenario tự viết thứ hai là `crowdsec/scenarios/lab-http-auth-bf.yaml`, dùng cho brute force trang đăng nhập web:

- Chỉ đếm phản hồi **401**.
- Gom theo **IP + đường dẫn**.
- Xô chứa 5, rò 1 lần mỗi 10 giây, nên lần sai thứ 6 dồn dập thì bị chặn.
- Phải tự viết vì scenario có sẵn trên Hub chỉ xét POST, còn trang `/admin/` của lab dùng GET kèm Basic Auth.

Scenario tự viết thứ ba là `crowdsec/scenarios/lab-multi-stage.yaml` — đây là cái "xịn" nhất, dùng kỹ thuật **tương quan (correlation)**. Ý tưởng: kẻ tấn công khôn ngoan sẽ đi **chậm & lén** để từng hành vi đều dưới ngưỡng (dò dưới 15 cổng, sai SSH dưới 5 lần, dò web dưới 4 request) nên **không scenario đơn lẻ nào bắn**. Scenario này nhìn tổng thể:

- Gom theo **IP nguồn**.
- Dùng `distinct` đếm số **loại giai đoạn** khác nhau của cùng một IP: recon (log tường lửa) → brute force (SSH sai) → khai thác web (401/403/404).
- Xô chứa 2, nên khi một IP chạm giai đoạn khác loại **thứ ba** thì tràn → sinh alert.
- Alert này bị chặn **4 giờ** (profile `multi_stage_remediation`, đặt trước profile mặc định) vì độ tin cậy cao nhất.

Nói ngắn: từng tầng thì "vô hình", nhưng một IP chạm cả chuỗi tấn công (recon → brute force → khai thác) chính là dấu hiệu rõ nhất. Chạy thử: `./scripts/lab.sh attack multi web1`.

# 5. AppSec (WAF): chặn ngay request đầu tiên

Leaky bucket cần nhiều sự kiện mới phát hiện được. Còn một request SQLi duy nhất cũng đủ gây hại. AppSec (`crowdsec/acquis.d/appsec.yaml`) xử lý trường hợp đó:

- Nginx bouncer gửi **từng request** sang crowdsec ở cổng 7422 **trước khi** nginx xử lý.
- AppSec so request với hai bộ luật: `crs-inband` (219 luật OWASP CRS cho SQLi, XSS, LFI, RCE...) và `appsec-default` (virtual patching cho các CVE cụ thể như Log4Shell).
- Request khớp luật thì nginx trả **403 ngay**, request không tới được ứng dụng. Đồng thời AppSec sinh sự kiện, IP nào gửi nhiều request độc sẽ bị cấm luôn.

Đây là khác biệt lớn nhất so với Fail2ban: Fail2ban chỉ đọc log **sau khi** request đã chạy xong.

# 6. Lab gồm những máy nào

Tất cả chạy bằng `docker-compose.yml`, trong mạng `10.88.0.0/24` loại **internal**: không có đường ra Internet nên tấn công không thể lọt ra ngoài. Riêng crowdsec và grafana có thêm mạng `uplink` để tải Hub và nói chuyện với CAPI.

| Máy | IP | Vai trò |
|---|---|---|
| crowdsec | .10 | Agent + LAPI + AppSec |
| web1 | .21 | Máy chủ được bảo vệ: sshd, nginx, 2 bouncer |
| web2 | .22 | Như web1, thêm faillock và AllowUsers (`HARDEN=1`) |
| web3 | .23 | Đối chứng: cùng image nhưng chỉ chạy Fail2ban |
| attacker | .66 | Máy tấn công (sshpass/hydra, nmap, curl) |
| attacker2 | .77 | IP có sẵn trong blocklist chia sẻ |
| user | .44 | Người dùng hợp lệ, không whitelist, dùng để đo chặn nhầm |
| admin | .5 | Quản trị viên, có trong whitelist |
| prometheus / grafana | .30 / .31 | Thu metric, vẽ dashboard |

Trên mỗi web server có thêm các lớp bảo vệ ngoài CrowdSec:

- **nftables `labfw`** (`victim/labfw.nft`): chỉ mở cổng 22 và 80. Gói SYN tới cổng khác bị drop **và ghi log** qua ulogd. CrowdSec đọc log này (`fw.log`) để phát hiện quét cổng. Quét SYN không chạm tới ứng dụng nào nên sẽ không có log ứng dụng, phải dùng log tường lửa.
- **nginx** (`victim/nginx-site.conf`): `limit_conn 30` giới hạn 30 kết nối đồng thời mỗi IP. Trang `/admin/` có `limit_req 2r/s` để làm chậm brute force đăng nhập.
- **Riêng web2 có thêm faillock** (`victim/faillock.conf`): sai 5 lần trong 15 phút thì **khóa tài khoản** 10 phút. Ngoài ra `AllowUsers admin@10.88.0.5` chỉ cho quản trị SSH từ máy admin. Tác dụng của hai cơ chế này giải thích ở kịch bản 13 (mục 7).

# 7. Các kịch bản và chúng chứng minh điều gì

| # | Kịch bản | Cơ chế đứng sau | Chứng minh |
|---|---|---|---|
| 1a | Brute force SSH, chế độ simulation | Có alert nhưng không ra decision | Không có bảo vệ thì đoán ra mật khẩu ở lần thử 45 |
| 1b | Brute force SSH, bật chặn | `ssh-bf` → profile 15 phút → nftables | Bị chặn sau khoảng 6–8 lần sai, không vào được |
| 2 | Dò quét HTTP | AppSec + scenario `http-sensitive-files`... | Request dò bị 403, IP bị cấm |
| 16 | Quét cổng SYN | log nftables → `iptables-scan-multi_ports` | Bị chặn sau khoảng 3–4 giây |
| 17 | Tấn công đa giai đoạn "chậm & lén" | correlation `lab/multi-stage-attacker` | Từng tầng dưới ngưỡng nên không scenario nào bắn; chỉ scenario tương quan chặn IP (4 giờ) |
| 3 | Flood | `lab/http-flood` → cấm 2 phút | Giới hạn tốc độ bằng leaky bucket |
| 3b | Mở nhiều kết nối đồng thời | nginx `limit_conn` | 20 kết nối thì không lỗi; 80 kết nối thì khoảng 500/600 request bị 503 |
| 4 | Chia sẻ giữa các server | Chung một LAPI | Tấn công web1 thì bị chặn cả ở web2 |
| 5 | Blocklist ngoài | `cscli decisions import` | attacker2 bị chặn **trước khi** tấn công |
| 8 | Blocklist cộng đồng | CAPI | Nhận danh sách IP xấu từ cộng đồng |
| 6 | Whitelist | parser s02 | admin flood thoải mái vẫn không bị chặn |
| 7 | Tái phạm | `duration_expr` | Thời gian cấm 15 → 30 → 45 phút |
| 9 | Tấn công web | AppSec | web1 chặn 8/8 payload, web3 (Fail2ban) lọt cả 8 |
| 11 | Xuất alert cho SIEM | notification file | Mỗi alert ghi thành 1 dòng JSON |
| 12 | Brute force trang đăng nhập web | `limit_req` + `lab/http-auth-bf` | Bị chặn sau khoảng 10 lần sai, không ra mật khẩu |
| 13 | Harden web2 | faillock + AllowUsers | Tài khoản bị khóa; có mật khẩu đúng cũng không vào được |
| 10, 14, 15 | So sánh với Fail2ban, đo chặn nhầm, đo lặp | script đo | Ra số liệu cho báo cáo |

**Giải thích riêng kịch bản 13 vì dễ bị hỏi.** CrowdSec chặn theo **IP**. Kẻ tấn công có nhiều IP có thể mỗi IP thử vài lần, chưa IP nào đủ ngưỡng bị chặn. faillock đếm theo **tài khoản**, nên bất kể đến từ bao nhiêu IP, tổng 5 lần sai là khóa. Vì vậy demo cố tình rải 5 lần sai qua 3 IP (.66, .77, .44) để cho thấy hai cơ chế bổ sung cho nhau.

Lúc đầu demo chỉ dùng 2 IP và bị hỏng: CrowdSec chặn IP .66 trước khi nó kịp sai lần thứ 5, nên faillock chỉ đếm được 4. Đó là lý do phải luân phiên 3 IP.

# 8. Kết quả, cách nói khi trình bày

**Brute force SSH: CrowdSec và Fail2ban ngang nhau.**

| Chỉ số (đo 10 vòng) | CrowdSec | Fail2ban |
|---|---|---|
| Số lần sai lọt tới sshd | 7,2 ± 1,6 | 11,6 ± 1,2 |
| Thời gian tới khi bị chặn | 9,0 ± 1,3 giây | 7,9 ± 1,4 giây |
| Số vòng brute force thành công | 0/10 | 0/10 |

Cả hai đều đọc log và có ngưỡng khoảng 5 lần, nên kết quả gần nhau là đúng.

**CrowdSec hơn ở bốn điểm:**

- Chia sẻ chặn giữa các máy chủ.
- WAF chặn ngay request đầu tiên (8/8 so với 0/8).
- Có sẵn scenario cho HTTP.
- Có threat intelligence từ cộng đồng.

**CrowdSec thua về tài nguyên:** khoảng 179 MiB (agent và LAPI) cộng 25 MiB (bouncer), so với 22 MiB của Fail2ban, vì chạy thêm LAPI, AppSec và dữ liệu cộng đồng.

**Chặn nhầm:** duyệt web bình thường không bị chặn. Gõ sai SSH 2 lần bằng 2 kết nối riêng thì **bị chặn**, vì mỗi lần sai sinh 3 dòng log trong khi xô `ssh-bf` chỉ chứa 5. Báo cáo ghi thẳng điều này kèm cách giảm: whitelist dải IP văn phòng hoặc VPN, dùng khóa SSH thay mật khẩu, chạy simulation trước khi bật chặn.

# 9. Đối chiếu TCVN 14423:2026

Đề tài thuộc nhóm B nên phải lập bảng **điều khoản → cấu hình → bằng chứng** (`docs/tcvn-14423-mapping.md`). Đối chiếu theo cấp độ 3 (mục 5). Các ví dụ dễ nhớ:

- **5.5.2.2(a)**, khóa tài khoản khi đăng nhập sai nhiều lần → `faillock.conf`.
- **5.12.2.5**, giới hạn địa chỉ được phép quản trị → `AllowUsers admin@10.88.0.5`.
- **5.12.2.4(d), 5.13.2.2**, tường lửa chỉ mở dịch vụ cần thiết → `labfw.nft`.
- Phát hiện và ngăn chặn tấn công → CrowdSec cùng bouncer.
- Lưu nhật ký → `config.yaml.local` giữ alert và decision 90 ngày.

Bằng chứng được thu tự động bằng lệnh `./scripts/lab.sh evidence`.

# 10. Hạn chế (cần nói chủ động khi trình bày)

- Chỉ phát hiện được những gì **có trong log** hoặc đi qua bouncer. Tấn công không để lại log thì không thấy.
- Chặn theo IP nên **kẻ tấn công nhiều IP** (botnet) né được. Cần faillock bổ sung, như kịch bản 13.
- Có độ trễ: phải đợi bouncer đồng bộ (2 giây trong lab, mặc định 10 giây) và đợi xô tràn.
- Có thể chặn nhầm (mục 8). Ngưỡng 10 req/s chỉ hợp với lab, hệ thống thật phải đo baseline lưu lượng trước.
- Tốn RAM hơn Fail2ban. Phần CAPI phụ thuộc dịch vụ bên ngoài và có chia sẻ IP ra ngoài.

# 11. Repo và lệnh cần biết

```
./scripts/lab.sh up          dựng lab (tự sinh .env có API key ngẫu nhiên, không commit)
./scripts/lab.sh help        xem toàn bộ lệnh
./scripts/lab.sh attack ssh web1 | reset | decisions | alerts | check
./scripts/selftest.sh        tự kiểm 26 hạng mục (~17 phút)
./scripts/demo-video.sh      demo 11 cảnh (bản đã quay thành video)
```

| Thư mục | Nội dung |
|---|---|
| `crowdsec/` | Toàn bộ cấu hình CrowdSec (mục 3–5) |
| `victim/` | Image web server |
| `attacker/` | Image và script tấn công |
| `monitoring/` | Grafana và Prometheus |
| `docs/` | Ghi chú, số liệu, bảng TCVN, câu hỏi ôn vấn đáp (`qa-prep.md`) |

# 12. Cách học nhanh nhất

1. Dựng lab bằng `./scripts/lab.sh up`.
2. Chạy kịch bản 1b: `./scripts/lab.sh attack ssh web1`.
3. Trong lúc chạy, mở `./scripts/lab.sh decisions` và `./scripts/lab.sh nft web1` để tận mắt thấy IP đi từ alert → decision → nftables set.
4. Đọc lại mục 3 kèm 4 file: `crowdsec/acquis.yaml`, `crowdsec/parsers/s02-enrich/lab-whitelist.yaml`, `crowdsec/scenarios/lab-http-flood.yaml`, `crowdsec/profiles.yaml`.

Nắm được 4 file này là trả lời được phần lớn câu hỏi vấn đáp.

**Mỗi người nên tự giải thích được:**

- Vì sao thời gian cấm tăng dần (`profiles.yaml`).
- capacity và leakspeed nghĩa là gì (`lab-http-flood.yaml`).
- Vì sao phải tắt whitelist mặc định của Hub.
- Đường đi của một decision từ LAPI về bouncer rồi vào nftables.
- Vì sao cần cả faillock lẫn CrowdSec.

**Các file kết quả khác:** báo cáo (`BaoCao_CrowdSec.pdf`, bản tiếng Anh `Report_CrowdSec_EN.pdf`), video demo (`crowdsec-demo.mp4`, 5:27), slide tiếng Việt và tiếng Anh (16 trang).
