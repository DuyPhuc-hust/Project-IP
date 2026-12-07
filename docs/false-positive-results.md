# Kết quả đo chặn nhầm (false positive)

Đo tự động bằng `scripts/false-positive.sh` lúc 2026-12-07 21:56. Máy `user` (10.88.0.44) **không** nằm trong whitelist, truy cập web1 (CrowdSec + AppSec).

## Hành vi của người dùng hợp lệ

| # | Hành vi | Mong đợi | Kết quả |
|---|---|---|---|
| T1 | Duyệt web 60s, ~2 req/s, 5 lần gõ sai đường dẫn (404) | Không chặn | không bị chặn |
| T2 | 3 đợt x 60 request song song (trang có nhiều ảnh/CSS/JS) | Không chặn | không bị chặn |
| T3a | SSH: sai 1 lần rồi đúng, lặp lại sau 40s | Không chặn | không bị chặn |
| T3b | SSH: sai 2 lần liên tiếp (2 kết nối riêng) rồi đúng | Không chặn | BỊ CHẶN (crowdsecurity/ssh-bf) |

## Ngưỡng giới hạn tốc độ (scenario `lab/http-flood`)

Lý thuyết leaky bucket: xô chứa 100, rò 10 request/giây. Gửi đều R request/giây (R > 10) thì xô đầy sau khoảng 100 / (R − 10) giây; R ≤ 10 thì không bao giờ tràn. Mỗi mức đo trong 30 giây.

| Tốc độ gửi | Dự đoán | Thực đo |
|---|---|---|
| 5 req/s | không bị chặn | không bị chặn |
| 9 req/s | không bị chặn | không bị chặn |
| 15 req/s | sau ~20s | bị chặn ở giây thứ 20 (lab/http-flood) |
| 20 req/s | sau ~10s | bị chặn ở giây thứ 11 (lab/http-flood) |
| 30 req/s | sau ~5s | bị chặn ở giây thứ 7 (lab/http-flood) |

## Nhận xét

- Mỗi lần đăng nhập SSH sai bằng một kết nối riêng sinh **3 dòng log** (pam_unix, Failed password, Connection closed), trong khi xô `ssh-bf` chỉ chứa 5 sự kiện. Vì vậy 2 lần sai liên tiếp đã đủ bị chặn 15 phút. Gõ sai trong cùng một phiên (ssh hỏi lại mật khẩu) thì ít sự kiện hơn.
- Cách giảm chặn nhầm: whitelist dải IP văn phòng/VPN, dùng khóa SSH thay mật khẩu, chạy simulation mode trước khi bật chặn, hoặc viết scenario riêng với capacity lớn hơn.
- Ngưỡng 10 req/s chỉ phù hợp với trang tĩnh trong lab; hệ thống thật cần đo baseline lưu lượng (trang nhiều tài nguyên, API, crawler) trước khi đặt ngưỡng.
