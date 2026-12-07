# Kịch bản quay video demo (≤ 10 phút)

Chuẩn bị trước khi quay: `./scripts/lab.sh up` và chờ xong; mở 2 terminal (trái: tấn công, phải: `watch -n1 docker compose exec -T crowdsec cscli decisions list`) và một tab Grafana (http://127.0.0.1:3000). Nên chạy trước `./scripts/lab.sh compare` để có sẵn bảng số liệu.

Cách nhanh nhất: `./scripts/demo.sh` chạy lần lượt mọi cảnh dưới đây, tự đợi hết blackhole giữa các cảnh, và nhấn Enter để sang cảnh tiếp theo trong lúc thuyết minh. Cảnh KB3 có thêm phần `connlimit` (nginx `limit_conn`, TCVN 7.2.1.2đ). Hai cảnh đánh dấu "tùy chọn" làm video dài quá 10 phút: chọn một trong hai, hoặc cắt bớt phần chờ blackhole khi dựng.

| Thời gian | Nội dung | Lệnh / thao tác | Điểm cần nói |
|---|---|---|---|
| 0:00–0:40 | Giới thiệu lab | Sơ đồ trong README, `./scripts/lab.sh status` | 3 máy chủ (2 CrowdSec, 1 Fail2ban đối chứng), mạng lab cô lập, bouncer đã kết nối |
| 0:40–1:20 | **KB1a: chưa có bảo vệ** | `simulation on`, `attack ssh web1 60` | Tìm ra mật khẩu ở lần thử #45; CrowdSec vẫn phát hiện (`alerts` có `(simul)`) |
| 1:20–2:00 | Cấu hình chính (đợi hết blackhole) | Mở `acquis.yaml`, `profiles.yaml`, `lab-http-flood.yaml`, `appsec.yaml` | Pipeline log → parser → scenario → profile → decision → bouncer |
| 2:00–3:00 | **KB1b: có bảo vệ** | `simulation off`, `reset`, `attack ssh web1 30`, `nft web1` | Sau khoảng 8 lần sai thì các lần thử sau đều timeout; Accepted 0; IP nằm trong nftables set |
| 3:00–3:30 | **KB4: chia sẻ giữa server** | `check attacker` | Chỉ tấn công web1 nhưng web2 cũng chặn |
| 3:30–4:30 | **KB9: WAF inline (AppSec)** | `reset`, `attack web web1`, rồi `attack web web3` | web1: 8/8 payload bị 403 ngay request đầu; web3 (không có AppSec): lọt hết |
| 4:30–5:30 | **KB3: giới hạn tốc độ** | `reset`, đợi khoảng 1 phút, `attack flood web1 15`, `decisions` | Khoảng 3s thì bị chặn, ban 2 phút do profile riêng |
| 5:30–6:15 | **KB2: dò quét** | `reset`, đợi khoảng 1 phút, `attack scan web2`, `alerts` | Mọi request dò quét bị AppSec trả 403; alert "anomaly score block" (CRS) và scenario HTTP |
| (tùy chọn) | **KB10: brute force đăng nhập web** | `reset`, đợi 1 phút, `attack webbf web1 20` | `limit_req` trả 429 làm chậm; khoảng 10 lần sai thì `lab/http-auth-bf` chặn IP; không tìm ra mật khẩu |
| 6:15–7:00 | **KB5–6: blocklist + whitelist** | `blocklist`, `check attacker2`; `docker compose exec admin /opt/attack/http-flood.sh web1 8`, `check admin` | attacker2 bị chặn trước khi tấn công; admin không bị chặn |
| 7:00–8:00 | **So sánh với Fail2ban** | `attack ssh web3 30`, `f2b`, `check attacker`; mở `docs/comparison-results.md` | Fail2ban chặn brute force ngang CrowdSec nhưng không chia sẻ, không có WAF, không có threat intel |
| (tùy chọn) | **TCVN bổ sung trên web2** | `harden` | 5 lần sai rải qua 2 IP thì faillock khóa tài khoản, mật khẩu đúng cũng bị từ chối; attacker có đúng mật khẩu admin vẫn không SSH được (AllowUsers) |
| 8:00–8:45 | Giám sát + SIEM | Grafana dashboard; `notify`; `cscli capi status` | Alert theo scenario, gói bị drop; alert dạng JSON để đẩy sang Wazuh; community blocklist |
| 8:45–10:00 | Hạn chế + TCVN | Lướt `docs/limitations.md`, `docs/tcvn-11930-mapping.md` | Độ trễ, phụ thuộc log, chặn theo IP, AppSec dễ chặn nhầm; đối chiếu TCVN |

Lưu ý:
- Sau mỗi lần một IP bị phát hiện, scenario đó có **blackhole khoảng 1 phút** (không sinh alert mới cho cùng IP). Lệnh `reset` chỉ gỡ decision chứ không xóa blackhole, nên giữa các kịch bản cùng loại phải đợi khoảng 1 phút. Dùng khoảng thời gian chờ đó để giải thích cấu hình, hoặc cắt bỏ khi dựng video.
- Thời hạn ban tăng dần theo số lần tái phạm, nên lab chạy lâu sẽ thấy ban rất dài. Trước khi quay nên `./scripts/lab.sh down -v && ./scripts/lab.sh up` để số liệu đẹp.
