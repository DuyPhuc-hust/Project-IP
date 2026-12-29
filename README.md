# CrowdSec Lab: chống dò quét, brute force, giới hạn tốc độ, chia sẻ blocklist

Project giữa kỳ môn **Thiết kế và quản trị mạng IP** (IT4815E), đề tài #15 (nhóm B, An toàn mạng, đối chiếu TCVN 14423:2026).

Lab dựng hoàn toàn bằng `docker compose`. Mạng tấn công là mạng Docker `internal` **cô lập, không ra Internet**.

## 1. Kiến trúc lab

```
                 uplink (Internet: Hub, Central API)
                        │                      │
                ┌───────┴────────┐       ┌─────┴─────┐
                │ crowdsec .10   │       │ grafana   │──► 127.0.0.1:3000
                │ agent + LAPI   │       │ .31       │
                └──┬─────────▲───┘       └─────▲─────┘
   đọc log (volume)│         │ decisions        │ PromQL
   ┌───────────────┘         │ (pull 2s)  ┌─────┴──────┐
   │                         │            │ prometheus │
 ┌─▼──────────────────┐ ┌────┴──────────┐ │ .30        │
 │ web1 .21 / web2 .22│ │ firewall +    │ └────────────┘
 │ sshd + nginx       │ │ nginx/AppSec  │
 │ rsyslog → log      │ │ bouncer       │  (bouncer chạy trong web1/web2)
 │ web2: + faillock, AllowUsers
 │ web3 .23: Fail2ban (đối chứng)
 └─▲──────────────────┘ └───────────────┘
   │ tấn công                    lab 10.88.0.0/24 (internal)
 ┌─┴───────────┐ ┌─────────────┐ ┌──────────┐
 │ attacker .66│ │attacker2 .77│ │ admin .5 │  user .44 (đo chặn nhầm)
 │ hydra, nmap │ │(trong       │ │(whitelist│
 └─────────────┘ │ blocklist)  │ └──────────┘
                 └─────────────┘
```

| Thành phần | Vai trò |
|---|---|
| `crowdsec` | Agent (đọc log → parser → scenario) + Local API (lưu alert/decision) + **AppSec** (WAF, cổng 7422, 219 luật OWASP CRS + virtual patching). Kết nối Central API để nhận blocklist cộng đồng. Xuất alert ra file JSON cho SIEM. |
| `web1`, `web2` | Máy chủ được bảo vệ: OpenSSH, Nginx, rsyslog; tường lửa nftables `labfw` chỉ mở cổng 22/80, gói SYN tới cổng khác bị drop và ghi log (ulogd2) để phát hiện quét cổng. Log ghi ra volume chia sẻ cho CrowdSec. Mỗi máy chạy **firewall bouncer (nftables, L3)** và **nginx bouncer (Lua, L7)**, nginx bouncer gửi từng request sang **AppSec (WAF)**. |
| `web2` (thêm) | Bật `HARDEN=1`: **`pam_faillock`** khóa tài khoản sau 5 lần sai (TCVN 5.5.2.2(a)) và **`AllowUsers admin@10.88.0.5`** chỉ cho quản trị SSH từ máy admin (5.12.2.5). web1 không bật để giữ kịch bản 1a (không bảo vệ thì đoán ra mật khẩu). |
| `web3` | Máy **đối chứng** cùng image nhưng chỉ dùng **Fail2ban** (jail sshd), không kết nối CrowdSec. Dùng để so sánh thực đo. |
| `attacker` | Máy tấn công: brute force SSH (sshpass song song, hoặc hydra với `TOOL=hydra`), nmap, curl. |
| `attacker2` | IP có sẵn trong blocklist chia sẻ, dùng để chứng minh chặn chủ động. |
| `admin` | Máy quản trị nằm trong whitelist, không bao giờ bị chặn. |
| `user` | Người dùng hợp lệ **không** nằm trong whitelist (10.88.0.44), dùng để đo chặn nhầm. |
| `prometheus`, `grafana` | Thu thập metric của CrowdSec và bouncer, hiển thị dashboard. |

Luồng xử lý: **log → acquisition → parser (s00 raw, s01 parse, s02 enrich/whitelist) → scenario (leaky bucket) → alert → profile → decision → bouncer kéo decision từ LAPI → nftables set → DROP**.

## 2. Cài đặt

Yêu cầu: Docker Engine/Desktop có Compose v2, `openssl`, `bash`. Đã thử trên macOS arm64 với Docker 29 và CrowdSec v1.8.2.

```bash
git clone <repo> && cd crowdsec-lab
./scripts/lab.sh up        # tự sinh .env (API key ngẫu nhiên), build và chạy
./scripts/lab.sh status    # kiểm tra 2 bouncer đã kết nối
```

Grafana chạy ở http://127.0.0.1:3000 (user `admin`, mật khẩu là `GRAFANA_PASSWORD` trong `.env`), dashboard **CrowdSec Lab**.

Kiểm thử tự động toàn bộ kịch bản (26 bước, khoảng 17 phút): `./scripts/selftest.sh`.

Dọn dẹp: `./scripts/lab.sh down -v`.

## 3. Kịch bản demo

Demo để quay video (≤ 10 phút, 11 cảnh, không phải chờ blackhole): `./scripts/demo-video.sh` (Enter để sang cảnh tiếp theo). Bản đầy đủ có chờ blackhole: `./scripts/demo.sh` (khoảng 15 phút). Thêm `AUTO=1` để tự chạy. Quay sẵn thành MP4 không tiếng (cần asciinema, agg, ffmpeg): `./scripts/record-video.sh`, kết quả ở `video/`.

Chạy `./scripts/lab.sh help` để xem tất cả các lệnh. Giữa các kịch bản nên chạy `./scripts/lab.sh reset` để gỡ chặn.

| # | Kịch bản | Lệnh | Kết quả mong đợi |
|---|---|---|---|
| 1a | Brute force SSH, **chưa chặn** (simulation) | `simulation on` rồi `attack ssh web1` | Tìm ra mật khẩu `qwerty@123` ở lần thử #45; CrowdSec vẫn sinh alert `(simul)ban` |
| 1b | Brute force SSH, **có chặn** | `simulation off`, `reset`, `attack ssh web1` | Bị chặn sau khoảng 6–8 lần sai, các lần thử sau đều timeout; auth.log ghi `Accepted: 0` |
| 2 | Dò quét (nmap, dò tệp nhạy cảm) | `attack scan web2` | Request dò quét bị AppSec trả 403; alert AppSec (CRS) và scenario HTTP (`http-sensitive-files`, `http-wordpress-scan`...) |
| 3 | Giới hạn tốc độ (scenario tự viết) | `attack flood web1` | Khoảng 3 giây sau thì `lab/http-flood` kích hoạt, cấm **2 phút** |
| 3b | Giới hạn kết nối đồng thời mỗi IP (nginx `limit_conn 30`) | `connlimit` | 20 kết nối đồng thời: 0 lỗi; 80 kết nối: khoảng 500/600 request bị 503 |
| 4 | Chia sẻ blocklist giữa các server | Sau 1b: `check attacker` | attacker bị chặn cả trên **web2** dù chỉ tấn công web1 |
| 5 | Chia sẻ blocklist từ nguồn ngoài | `blocklist`, rồi `check attacker2` | attacker2 bị chặn trước khi tấn công |
| 6 | Whitelist | `docker compose exec admin /opt/attack/http-flood.sh web1 10` | admin không bị chặn |
| 7 | Tái phạm thì tăng thời gian cấm | Lặp lại 1b nhiều lần, xem `decisions` | 15m → 30m → 45m... (`duration_expr`) |
| 9 | **WAF inline (AppSec)** | `attack web web1` rồi `attack web web3` | web1: 8/8 payload SQLi/XSS/LFI/RCE/Log4Shell/CVE bị **403 ngay request đầu**; web3: lọt hết |
| 10 | **So sánh với Fail2ban** | `compare` | Ghi bảng số liệu vào `docs/comparison-results.md` |
| 11 | Xuất alert cho SIEM (Wazuh) | `notify` | Mỗi alert là 1 dòng JSON trong `alerts.json` |
| 12 | **Brute force đăng nhập web** (HTTP Basic Auth `/admin/`) | `attack webbf web1` | nginx `limit_req` (2 req/s) làm chậm, khoảng 10 lần sai thì `lab/http-auth-bf` + `http-generic-bf` chặn IP; không tìm ra mật khẩu |
| 13 | **Khóa tài khoản + giới hạn địa chỉ quản trị** (web2) | `harden` | 5 lần sai rải qua 3 IP thì `pam_faillock` khóa tài khoản, mật khẩu đúng cũng bị từ chối; attacker có đúng mật khẩu admin vẫn không SSH được |
| 16 | **Quét cổng TCP SYN** (nmap -sS, không để lại log ứng dụng) | `attack portscan web1` | nftables log gói SYN bị drop → `iptables-scan-multi_ports` chặn IP sau khoảng 3–4s |
| 17 | **Tấn công đa giai đoạn "chậm & lén"** (correlation, scenario tự viết) | `attack multi web1` | Mỗi giai đoạn (recon + brute force + web) đều **dưới ngưỡng** nên không scenario đơn lẻ nào bắn; `lab/multi-stage-attacker` tương quan theo IP, thấy đủ 3 loại giai đoạn → cấm **4 giờ** |
| 14 | **Đo chặn nhầm** | `fp` | Ghi `docs/false-positive-results.md` (duyệt web, tải trang, gõ sai SSH, quét ngưỡng tốc độ) |
| 15 | **Đo lặp brute force** | `bench 10` | Ghi `docs/bruteforce-stats.md` (trung bình ± độ lệch chuẩn, CrowdSec và Fail2ban) |
| 8 | Blocklist cộng đồng (CAPI) | `docker compose exec crowdsec cscli capi status` / `cscli decisions list -a --origin CAPI` | Nhận danh sách IP độc hại từ cộng đồng |

Kiểm tra nhanh: `./scripts/lab.sh check` (attacker/attacker2/admin → web1/web2), `./scripts/lab.sh nft web1` (xem nftables set), `./scripts/lab.sh alerts`, `./scripts/lab.sh decisions`.

Thu thập bằng chứng cho bảng TCVN: `./scripts/lab.sh evidence` (ghi vào `evidence/<thời gian>/`).

## 4. Cấu trúc repo

```
docker-compose.yml               Toàn bộ lab
crowdsec/acquis.yaml             Nguồn log
crowdsec/profiles.yaml           Alert -> decision (2m rate-limit, 4h đa giai đoạn, 15m+ tăng dần)
crowdsec/config.yaml.local       Lưu alert/decision 90 ngày
crowdsec/acquis.d/appsec.yaml    Bật AppSec (WAF) trên cổng 7422
crowdsec/notifications/file.yaml Xuất alert ra JSON cho SIEM
crowdsec/scenarios/lab-http-flood.yaml   Scenario rate-limit tự viết (leaky bucket)
crowdsec/scenarios/lab-http-auth-bf.yaml Scenario brute force đăng nhập web tự viết
crowdsec/scenarios/lab-multi-stage.yaml  Scenario correlation đa giai đoạn tự viết (đếm distinct giai đoạn/IP)
crowdsec/parsers/s02-enrich/lab-whitelist.yaml  Whitelist admin/hạ tầng
crowdsec/blocklists/shared-blocklist.txt        Blocklist chia sẻ
victim/                          Image web1/web2 (sshd, nginx, rsyslog, bouncer)
attacker/                        Image công cụ tấn công + script + wordlist
monitoring/                      Prometheus + Grafana (provisioning + dashboard)
scripts/lab.sh                   Điều khiển lab / chạy từng kịch bản
scripts/demo-video.sh            Demo rút gọn để quay video (≤ 10 phút)
scripts/record-video.sh          Quay demo-video.sh thành MP4 + mốc thời gian từng cảnh
scripts/demo.sh                  Demo đầy đủ (có chờ blackhole)
scripts/collect-evidence.sh      Thu thập bằng chứng
scripts/selftest.sh              Kiểm thử tự động toàn bộ kịch bản
scripts/compare-fail2ban.sh      Đo so sánh CrowdSec và Fail2ban
scripts/false-positive.sh        Đo chặn nhầm người dùng hợp lệ
scripts/bench-bruteforce.sh      Đo lặp brute force SSH (thống kê)
docs/                            Ghi chú kỹ thuật, so sánh Fail2ban, bảng TCVN, tích hợp SIEM, ôn vấn đáp, kịch bản video
```

## 5. Điểm cấu hình đáng chú ý

- **`DISABLE_PARSERS=crowdsecurity/whitelists`**: parser whitelist mặc định của Hub bỏ qua mọi IP private, nên trong lab sẽ không phát hiện được gì. Lab thay nó bằng `lab/whitelist`. Khi triển khai thật trên Internet thì nên giữ parser mặc định.
- **API key bouncer** được sinh ngẫu nhiên vào `.env` (không commit) và đăng ký trước qua biến `BOUNCER_KEY_<tên>`.
- **Bouncer `update_frequency: 2s`** để demo nhanh (mặc định là 10s).
- Muốn lab hoàn toàn offline thì đặt `DISABLE_ONLINE_API=true` trong `.env`, khi đó không dùng Central API.

## 6. Tài liệu

| File | Nội dung |
|---|---|
| [docs/giai-thich-du-an.md](docs/giai-thich-du-an.md) | Giải thích toàn bộ dự án cho người mới đọc |
| [BaoCao/BaoCao_CrowdSec.pdf](BaoCao/BaoCao_CrowdSec.pdf) | Báo cáo (PDF, tiếng Việt) |
| [BaoCao/Report_CrowdSec_EN.pdf](BaoCao/Report_CrowdSec_EN.pdf) | Báo cáo (PDF, tiếng Anh) |
| [docs/architecture-notes.md](docs/architecture-notes.md) | Kiến trúc, pipeline, leaky bucket, bảng so sánh, số liệu đo |
| [docs/comparison-results.md](docs/comparison-results.md) | Kết quả đo CrowdSec và Fail2ban |
| [docs/false-positive-results.md](docs/false-positive-results.md) | Kết quả đo chặn nhầm |
| [docs/bruteforce-stats.md](docs/bruteforce-stats.md) | Thống kê brute force SSH qua nhiều lần đo |
| [docs/limitations.md](docs/limitations.md) | Hạn chế |
| [docs/tcvn-14423-mapping.md](docs/tcvn-14423-mapping.md) | Đối chiếu TCVN 14423:2026 |
| [docs/integration.md](docs/integration.md) | Tích hợp Wazuh, Telegram, Grafana, Keycloak |
| [docs/qa-prep.md](docs/qa-prep.md) | Ôn vấn đáp |
| [docs/demo-video-script.md](docs/demo-video-script.md) | Kịch bản quay video |
| [docs/report-outline.md](docs/report-outline.md) | Dàn ý báo cáo |

> Mọi kịch bản tấn công chỉ thực hiện trong mạng lab cô lập.
