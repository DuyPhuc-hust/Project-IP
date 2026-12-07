# Brute force SSH: đo lặp 10 lần

Đo tự động bằng `scripts/bench-bruteforce.sh 10` lúc 2026-12-07 22:15. Mỗi vòng: brute force `admin` bằng wordlist 148 mật khẩu (mật khẩu đúng ở dòng 45), 4 luồng song song, tối đa 20 giây; giữa các vòng gỡ chặn và chờ hết blackhole.

| Chỉ số (trung bình ± độ lệch chuẩn, min–max) | CrowdSec (web1) | Fail2ban (web3) |
|---|---|---|
| Số lần đăng nhập sai lọt tới sshd | 7.2 ± 1.6 (4–8) | 11.6 ± 1.2 (8–12) |
| Thời gian tới khi bị chặn (giây) | 9.0 ± 1.3 (7–10) | 7.9 ± 1.4 (4–9) |
| Số vòng brute force thành công | 0/10 | 0/10 |

Số liệu thô (công cụ, vòng, số lần sai, số lần thành công, giây tới khi bị chặn):

```
cs 1 8 0 9
f2b 1 12 0 8
cs 2 8 0 10
f2b 2 12 0 8
cs 3 8 0 10
f2b 3 12 0 8
cs 4 8 0 10
f2b 4 12 0 8
cs 5 8 0 7
f2b 5 12 0 8
cs 6 8 0 10
f2b 6 8 0 4
cs 7 8 0 10
f2b 7 12 0 8
cs 8 8 0 10
f2b 8 12 0 9
cs 9 4 0 7
f2b 9 12 0 9
cs 10 4 0 7
f2b 10 12 0 9
```

Ghi chú: thời gian đo theo đồng hồ của máy tấn công, độ phân giải 1 giây. Số lần sai lọt qua lớn hơn ngưỡng vì 4 luồng chạy song song trong lúc log được đọc và bouncer cập nhật (chu kỳ 2 giây).
