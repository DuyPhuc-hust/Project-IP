# Kịch bản quay video demo (≤ 10 phút)

Chuẩn bị trước khi quay: `./scripts/lab.sh up` và chờ xong; mở 2 terminal (trái: tấn công, phải: `watch -n1 docker compose exec -T crowdsec cscli decisions list`) và một tab Grafana (http://127.0.0.1:3000).

| Thời gian | Nội dung | Lệnh / thao tác | Điểm cần nói |
|---|---|---|---|
| 0:00–0:45 | Giới thiệu lab | Mở `docker-compose.yml`, `./scripts/lab.sh status` | Sơ đồ mạng, 2 bouncer đã kết nối, mạng lab cô lập |
| 0:45–1:30 | Cấu hình chính | Mở `acquis.yaml`, `profiles.yaml`, `lab-http-flood.yaml`, `lab-whitelist.yaml` | Pipeline log → parser → scenario → profile → decision → bouncer |
| 1:30–3:00 | **KB1a: chưa có bảo vệ** | `./scripts/lab.sh simulation on`, `./scripts/lab.sh attack ssh web1` | Tìm ra mật khẩu ở lần thử #45; CrowdSec vẫn phát hiện (`alerts` có `(simul)`) |
| 3:00–4:30 | **KB1b: có bảo vệ** | `simulation off`, `reset`, `attack ssh web1 30`, `check`, `nft web1` | Chỉ vài lần sai là bị chặn; Accepted 0; IP nằm trong nftables set |
| 4:30–5:15 | **KB4: chia sẻ giữa server** | `./scripts/lab.sh check attacker` | Chỉ tấn công web1 nhưng web2 cũng chặn |
| 5:15–6:15 | **KB2: dò quét** | `reset`, `attack scan web2`, `alerts` | Nhiều scenario: sensitive-files, admin probing, bad UA, CVE-2017-9841 |
| 6:15–7:15 | **KB3: giới hạn tốc độ** | chờ hết blackhole khoảng 1 phút (hoặc quay KB3 trước KB2), `reset`, `attack flood web1 15`, `decisions` | Khoảng 3s thì bị chặn, ban 2 phút do profile riêng |
| 7:15–8:00 | **KB5–6: blocklist + whitelist** | `blocklist`, `check attacker2`; `docker compose exec admin /opt/attack/http-flood.sh web1 8`, `check admin` | attacker2 bị chặn trước khi tấn công; admin không bị chặn |
| 8:00–9:00 | Giám sát | Grafana dashboard; `cscli capi status` | Alert theo scenario, gói bị drop, CAPI/community blocklist |
| 9:00–10:00 | Hạn chế + TCVN | Lướt `docs/limitations.md`, `docs/tcvn-11930-mapping.md` | Độ trễ, phụ thuộc log, chặn theo IP; đối chiếu TCVN |

Mẹo: lệnh `reset` gỡ decision nhưng không xóa trạng thái blackhole của scenario (1 phút). Nếu demo flood ngay sau scan thì đợi khoảng 1 phút.

Lưu ý: sau KB1a phải đợi khoảng 1 phút (blackhole của ssh-bf) rồi mới chạy KB1b, nếu không lượt tấn công đầu sẽ chưa bị chặn. Có thể dùng khoảng thời gian này để giải thích file cấu hình.
