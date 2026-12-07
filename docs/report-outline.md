# Dàn ý báo cáo (≤ 20 trang)

> Đề bài yêu cầu **báo cáo do nhóm tự viết** (không dùng AI để sinh báo cáo). File này chỉ là khung mục và chỉ chỗ lấy số liệu/bằng chứng trong repo; phần văn bản nhóm tự viết bằng lời của mình.

| Chương | Số trang gợi ý | Nội dung cần có | Lấy tư liệu ở đâu |
|---|---|---|---|
| 1. Giới thiệu | 1–1.5 | Bối cảnh tấn công dò quét/brute force; mục tiêu đề tài; phạm vi | Đề bài |
| 2. Kiến trúc và nguyên lý CrowdSec | 4–5 | Các thành phần (agent, LAPI, bouncer, CAPI, hub); pipeline parser s00/s01/s02; leaky bucket (vẽ hình); profile → decision; simulation; mô hình chia sẻ cộng đồng | `docs/architecture-notes.md` §1–4, docs.crowdsec.net |
| 3. So sánh | 1.5–2 | Với Fail2ban (có **số liệu thực đo**), iptables rate-limit, giải pháp thương mại | `docs/comparison-results.md`, `docs/architecture-notes.md` §5 |
| 4. Thiết kế và triển khai lab | 3–4 | Sơ đồ mạng; vai trò từng container; giải thích từng file cấu hình (acquis, profiles, scenario tự viết, whitelist, bouncer); lý do tắt `crowdsecurity/whitelists`; triển khai lặp lại (`lab.sh up`, `selftest.sh`); lỗi gặp phải (log chưa tồn tại → `log-init`) | `README.md`, `docker-compose.yml`, `crowdsec/` |
| 5. Kịch bản demo và kết quả | 4–5 | Các kịch bản (brute force, dò quét, rate limit, chia sẻ, AppSec, Fail2ban): mục tiêu, các bước, ảnh chụp, kết quả đo (bảng số liệu); Grafana | `docs/architecture-notes.md` §6, ảnh chụp terminal/Grafana, `evidence/` |
| 6. Đối chiếu TCVN 11930:2017 | 2–3 | Bảng điều khoản → cấu hình → bằng chứng (tra số điều trong bản gốc) | `docs/tcvn-11930-mapping.md`, `evidence/` |
| 7. Hạn chế và hướng phát triển | 1–1.5 | Những gì đã quan sát được; hướng phát triển: tích hợp Wazuh thật, SSO, LAPI HA, TLS, phát hiện SYN scan | `docs/limitations.md` |
| 8. Kết luận + tài liệu tham khảo | 0.5–1 | | |

Ảnh chụp nên có: `lab.sh status`; brute force tìm ra mật khẩu (1a) và bị chặn (1b); `attack web web1` và `web3` (AppSec 403 so với lọt); `lab.sh f2b`; `lab.sh notify`; `cscli alerts list`; `cscli alerts inspect -d <id>`; `lab.sh check` (bị chặn/mở); `lab.sh nft web1`; `cscli metrics`; dashboard Grafana; `cscli capi status`.
