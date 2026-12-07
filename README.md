# CrowdSec Lab: chống dò quét, brute force, giới hạn tốc độ, chia sẻ blocklist

Project giữa kỳ môn **Mạng thế hệ mới**, đề tài #15 (nhóm B, An toàn mạng, đối chiếu TCVN 11930:2017).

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
 │ web1 .21 / web2 .22│ │ firewall      │ └────────────┘
 │ sshd + nginx       │ │ bouncer       │
 │ rsyslog → log      │ │ (nftables)    │  (bouncer chạy trong web1/web2)
 └─▲──────────────────┘ └───────────────┘
   │ tấn công                    lab 10.88.0.0/24 (internal)
 ┌─┴───────────┐ ┌─────────────┐ ┌──────────┐
 │ attacker .66│ │attacker2 .77│ │ admin .5 │
 │ hydra, nmap │ │(trong       │ │(whitelist│
 └─────────────┘ │ blocklist)  │ └──────────┘
                 └─────────────┘
```

| Thành phần | Vai trò |
|---|---|
| `crowdsec` | Agent (đọc log → parser → scenario) + Local API (lưu alert/decision). Kết nối Central API để nhận blocklist cộng đồng. |
| `web1`, `web2` | Máy chủ được bảo vệ: OpenSSH, Nginx, rsyslog. Log ghi ra volume chia sẻ cho CrowdSec. Mỗi máy chạy một **firewall bouncer (nftables)**. |
| `attacker` | Máy tấn công: brute force SSH (sshpass song song, hoặc hydra với `TOOL=hydra`), nmap, curl. |
| `attacker2` | IP có sẵn trong blocklist chia sẻ, dùng để chứng minh chặn chủ động. |
| `admin` | Máy quản trị nằm trong whitelist, không bao giờ bị chặn. |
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

Kiểm thử tự động toàn bộ kịch bản (khoảng 5 phút): `./scripts/selftest.sh`.

Dọn dẹp: `./scripts/lab.sh down -v`.

## 3. Kịch bản demo

Chạy `./scripts/lab.sh help` để xem tất cả các lệnh. Giữa các kịch bản nên chạy `./scripts/lab.sh reset` để gỡ chặn.

| # | Kịch bản | Lệnh | Kết quả mong đợi |
|---|---|---|---|
| 1a | Brute force SSH, **chưa chặn** (simulation) | `simulation on` rồi `attack ssh web1` | Tìm ra mật khẩu `qwerty@123` ở lần thử #45; CrowdSec vẫn sinh alert `(simul)ban` |
| 1b | Brute force SSH, **có chặn** | `simulation off`, `reset`, `attack ssh web1` | Bị chặn sau khoảng 6–8 lần sai, các lần thử sau đều timeout; auth.log ghi `Accepted: 0` |
| 2 | Dò quét (nmap, dò tệp nhạy cảm) | `attack scan web2` | Alert `http-sensitive-files`, `http-admin-interface-probing`, `http-bad-user-agent`, `CVE-2017-9841`... |
| 3 | Giới hạn tốc độ (scenario tự viết) | `attack flood web1` | Khoảng 3 giây sau thì `lab/http-flood` kích hoạt, cấm **2 phút** |
| 4 | Chia sẻ blocklist giữa các server | Sau 1b: `check attacker` | attacker bị chặn cả trên **web2** dù chỉ tấn công web1 |
| 5 | Chia sẻ blocklist từ nguồn ngoài | `blocklist`, rồi `check attacker2` | attacker2 bị chặn trước khi tấn công |
| 6 | Whitelist | `docker compose exec admin /opt/attack/http-flood.sh web1 10` | admin không bị chặn |
| 7 | Tái phạm thì tăng thời gian cấm | Lặp lại 1b nhiều lần, xem `decisions` | 15m → 30m → 45m... (`duration_expr`) |
| 8 | Blocklist cộng đồng (CAPI) | `docker compose exec crowdsec cscli capi status` / `cscli decisions list -a --origin CAPI` | Nhận danh sách IP độc hại từ cộng đồng |

Kiểm tra nhanh: `./scripts/lab.sh check` (attacker/attacker2/admin → web1/web2), `./scripts/lab.sh nft web1` (xem nftables set), `./scripts/lab.sh alerts`, `./scripts/lab.sh decisions`.

Thu thập bằng chứng cho bảng TCVN: `./scripts/lab.sh evidence` (ghi vào `evidence/<thời gian>/`).

## 4. Cấu trúc repo

```
docker-compose.yml               Toàn bộ lab
crowdsec/acquis.yaml             Nguồn log
crowdsec/profiles.yaml           Alert -> decision (2m rate-limit, 15m+ tăng dần)
crowdsec/config.yaml.local       Lưu alert/decision 90 ngày
crowdsec/scenarios/lab-http-flood.yaml   Scenario rate-limit tự viết (leaky bucket)
crowdsec/parsers/s02-enrich/lab-whitelist.yaml  Whitelist admin/hạ tầng
crowdsec/blocklists/shared-blocklist.txt        Blocklist chia sẻ
victim/                          Image web1/web2 (sshd, nginx, rsyslog, bouncer)
attacker/                        Image công cụ tấn công + script + wordlist
monitoring/                      Prometheus + Grafana (provisioning + dashboard)
scripts/lab.sh                   Điều khiển lab / chạy demo
scripts/collect-evidence.sh      Thu thập bằng chứng
scripts/selftest.sh              Kiểm thử tự động toàn bộ kịch bản
docs/                            Ghi chú kỹ thuật, bảng TCVN, kịch bản video
```

## 5. Điểm cấu hình đáng chú ý

- **`DISABLE_PARSERS=crowdsecurity/whitelists`**: parser whitelist mặc định của Hub bỏ qua mọi IP private, nên trong lab sẽ không phát hiện được gì. Lab thay nó bằng `lab/whitelist`. Khi triển khai thật trên Internet thì nên giữ parser mặc định.
- **API key bouncer** được sinh ngẫu nhiên vào `.env` (không commit) và đăng ký trước qua biến `BOUNCER_KEY_<tên>`.
- **Bouncer `update_frequency: 2s`** để demo nhanh (mặc định là 10s).
- Muốn lab hoàn toàn offline thì đặt `DISABLE_ONLINE_API=true` trong `.env`, khi đó không dùng Central API.

## 6. Hạn chế đã quan sát

Xem [docs/limitations.md](docs/limitations.md).

> Mọi kịch bản tấn công chỉ thực hiện trong mạng lab cô lập.
