# Ôn vấn đáp: câu hỏi hay gặp và ý chính để trả lời

Gợi ý ý chính để nhóm tự ôn, nên tự diễn đạt lại bằng lời của mình. Mỗi câu ghi kèm file/lệnh để mở ra minh họa khi được hỏi.

## A. Nguyên lý

**1. CrowdSec hoạt động thế nào, tóm tắt trong 30 giây?**
Đọc log, parse thành sự kiện, đưa vào scenario (leaky bucket); xô tràn thì sinh alert; LAPI dùng profile để biến alert thành decision; bouncer kéo decision về và chặn. Tách *phát hiện* (agent) khỏi *thực thi* (bouncer), giao tiếp qua API.

**2. Leaky bucket là gì? Vì sao không đếm đơn giản "5 lần trong 1 phút"?**
Mỗi IP có một xô, mỗi sự kiện đổ thêm 1, xô rò dần theo `leakspeed`, tràn khi vượt `capacity`. Cách này cho phép người dùng hợp lệ thỉnh thoảng gõ sai mà không bị chặn, nhưng chặn được tấn công dồn dập. So với cửa sổ cố định thì không bị lách bằng cách tấn công ở ranh giới cửa sổ. *Minh họa: `crowdsec/scenarios/lab-http-flood.yaml` (capacity 100, leakspeed 100ms, tức burst 100 rồi duy trì 10 req/s).*

**3. `blackhole` là gì?**
Sau khi xô của một IP tràn, bỏ qua IP đó trong khoảng thời gian này để không sinh alert trùng lặp. Lab gặp thực tế: chạy flood ngay sau scan thì không sinh alert mới vì đang trong blackhole 1 phút.

**4. Alert và decision khác nhau thế nào?**
Alert là "đã phát hiện hành vi X từ IP Y" (kết quả của scenario). Decision là "làm gì với Y, trong bao lâu" (ban 15m, captcha...), do profile quyết định. Một alert có thể không có decision (vd. `http-technology-probing`, hoặc simulation mode).

**5. Các stage parser s00/s01/s02 làm gì?**
s00-raw tách khung log (syslog: timestamp, program); s01-parse là parser theo ứng dụng (sshd, nginx: trích IP, user, status); s02-enrich làm giàu thông tin (GeoIP, dateparse) và **whitelist**.

**6. Bouncer chặn ở tầng nào?**
Lab dùng hai loại: firewall bouncer chặn ở **tầng mạng (L3)**, thêm IP vào nftables set, hook `input`, gói tin bị drop (`./scripts/lab.sh nft web1`). Nginx bouncer chặn ở **tầng ứng dụng (L7)**, trả 403 và gửi request sang AppSec để soi nội dung.

**7. AppSec khác phần còn lại của CrowdSec thế nào?**
Phần còn lại phân tích log *sau khi* request đã xử lý xong (có độ trễ). AppSec là WAF: nginx bouncer gửi *từng request* sang CrowdSec để kiểm tra *trước khi* xử lý, và chặn ngay request đầu tiên (inline). Lab nạp 219 luật (OWASP CRS + virtual patching). *Minh họa: `attack web web1` cho ra 8/8 bị chặn 403, `attack web web3` lọt hết.*

**8. Community blocklist / CAPI hoạt động thế nào? Có lo ngại gì không?**
Mỗi instance gửi signal (IP, scenario, thời điểm) lên Central API; CrowdSec tổng hợp, chấm điểm và phát lại danh sách IP độc hại. Lo ngại về quyền riêng tư (IP bị gửi ra ngoài), dương tính giả, phụ thuộc nhà cung cấp; có thể tắt bằng `DISABLE_ONLINE_API`.

## B. Câu hỏi về lab / code

**9. Vì sao lại tắt `crowdsecurity/whitelists`?**
Parser này bỏ qua mọi IP private (10/8, 172.16/12, 192.168/16). Lab dùng 10.88.0.0/24 nên giữ nguyên thì không phát hiện được gì. Thay bằng `lab/whitelist` chỉ chứa máy admin và hạ tầng. Thực tế: tấn công từ *bên trong* mạng nội bộ cũng sẽ bị bỏ qua nếu giữ mặc định, và đó là một rủi ro.

**10. CrowdSec đọc log của web1/web2 bằng cách nào?**
rsyslog/nginx trên web1 ghi log ra docker volume `web1-logs`, volume này được mount read-only vào container crowdsec (`/var/log/web1`). Cấu hình ở `crowdsec/acquis.yaml`.

**11. Service `log-init` để làm gì?**
CrowdSec chỉ theo dõi file đã tồn tại lúc khởi động. Lần dựng mới đầu tiên, file chưa có nên CrowdSec không đọc, và brute force đã **thành công**. `log-init` tạo sẵn file trước. Đây là ví dụ cho hạn chế "phụ thuộc vào log".

**12. Bouncer xác thực với LAPI thế nào?**
Bằng API key. Key được sinh ngẫu nhiên vào `.env` (không commit) và đăng ký trước qua biến `BOUNCER_KEY_<tên>` của container crowdsec. Kiểm tra: `cscli bouncers list`.

**13. Vì sao chặn ở web1 mà web2 cũng chặn?**
Cả hai bouncer đều kéo decision từ *cùng một* LAPI. Decision gắn với IP chứ không gắn với máy, nên mọi bouncer đều áp dụng. Fail2ban (web3) không làm được điều này.

**14. Profile làm gì trong lab?**
`crowdsec/profiles.yaml`: rate-limit thì ban 2 phút (ngắn, tránh chặn nhầm lâu); còn lại ban 15 phút và tăng dần khi tái phạm (`duration_expr` dựa trên số decision trước đó: 15m, 30m, 45m...); mọi alert đều xuất ra file JSON để SIEM đọc.

**15. Simulation mode dùng để làm gì?**
Phát hiện nhưng không chặn. Dùng để thử ngưỡng trên hệ thống thật trước khi bật chặn. Lab dùng nó để tạo trạng thái "chưa bảo vệ" (KB1a: tìm ra mật khẩu ở lần thử #45).

**16. Vì sao kẻ tấn công vẫn thử được khoảng 8 lần trước khi bị chặn?**
Xô `ssh-bf` chứa 5 sự kiện, nhưng mỗi lần SSH sai sinh **3 dòng log** (pam_unix, Failed password, Connection closed), nên chỉ khoảng 2 lần sai là tràn. Số lần lọt qua lớn hơn vì độ trễ ghi log, đọc log, chu kỳ kéo decision của bouncer (2s), và 4 luồng song song vẫn tiếp tục thử trong thời gian đó. Thống kê nhiều lần đo: `docs/bruteforce-stats.md`.

**17. Vì sao không dùng hydra mà tự viết script brute force?**
Hydra chạy nhiều luồng với ssh đôi khi bỏ sót lần thử (đo được: 79 lần thử nhưng không trúng mật khẩu ở vị trí 45), làm demo không ổn định. Script sshpass đảm bảo mỗi mật khẩu được thử đúng một lần. Hydra vẫn dùng được với `TOOL=hydra`.

**18. Lab đã cô lập như thế nào?**
Mạng `lab` là Docker network `internal: true`, không có đường ra Internet; attacker chỉ nằm trong mạng này. Chỉ crowdsec (cần Hub/CAPI) và grafana (cần publish cổng) có thêm mạng `uplink`. Grafana chỉ publish lên 127.0.0.1.

## C. So sánh và hạn chế

**19. So với Fail2ban thì CrowdSec hơn ở đâu? Có số liệu không?**
Xem `docs/comparison-results.md` (đo thực tế). Với brute force SSH đơn lẻ thì hai bên tương đương. CrowdSec hơn ở: chia sẻ giữa các máy, WAF inline, scenario HTTP có sẵn, threat intel cộng đồng. Fail2ban nhẹ hơn và đơn giản hơn.

**20. So với giải pháp thương mại (Cloudflare, F5, NGFW)?**
Thương mại chặn ở biên, chống DDoS băng thông, có ML và threat intel riêng, nhưng đắt và dữ liệu đi qua bên thứ ba. CrowdSec miễn phí, tự host, nhưng chặn tại máy chủ nên không chống được DDoS lớn.

**21. Hạn chế lớn nhất là gì?**
(1) Phát hiện dựa trên log nên có độ trễ (AppSec khắc phục một phần cho HTTP); (2) không có log thì không phát hiện; (3) chặn theo IP nên kẻ tấn công đổi IP được, NAT thì dễ chặn nhầm; (4) SYN scan thuần không để lại log. Xem `docs/limitations.md`.

**22. Rate limit 10 req/s có hợp lý không?**
Chỉ hợp lý cho lab. Thực tế phải đo baseline lưu lượng; trang nhiều tài nguyên, crawler, health check dễ bị chặn nhầm. Nên chạy simulation trước và dùng ban ngắn hoặc captcha.

**23. Đáp ứng TCVN 14423:2026 thế nào? Có đáp ứng đầy đủ không?**
Xem `docs/tcvn-14423-mapping.md` (đối chiếu cấp độ 3 = mục 5, tra theo bản chính thức). Đáp ứng tốt: phòng chống xâm nhập và cập nhật signature (5.12.2.2(a), 5.13.2.2), tường lửa máy chủ (5.12.2.4(d), 5.13.2.2), giới hạn kết nối đồng thời (5.12.2.4(e)), **chống SQLi/XSS/LFI/command injection (5.17.2.3)**, giới hạn địa chỉ quản trị từ xa (5.12.2.5). Phải trả lời thẳng các mục **đáp ứng một phần/không đáp ứng**: lưu log tập trung 3 tháng (5.8.2.1, mới áp dụng cho dữ liệu CrowdSec), giám sát sự cố (5.13.2.1, công cụ có nhưng quy trình do tổ chức ban hành), CSRF, phân vùng mạng đầy đủ. Khóa tài khoản khi đăng nhập sai (5.5.2.2(a)): web1 chỉ chặn IP, web2 bổ sung `pam_faillock` khóa theo tài khoản.

**24. Nếu LAPI chết thì sao?**
Bouncer giữ decision đã có (nftables set có timeout) nhưng không nhận decision mới; agent không đẩy được alert. Giải pháp: LAPI HA với PostgreSQL, giám sát healthcheck.

**25. Muốn triển khai thật cho công ty thì cần thay đổi gì so với lab?**
Bật lại whitelist mặc định (hoặc chỉnh cho mạng nội bộ); bật TLS cho LAPI; dùng PostgreSQL; đăng ký Console; chỉnh ngưỡng theo baseline; tắt đăng nhập SSH bằng mật khẩu; tích hợp SIEM và gửi thông báo; giữ `update_frequency` mặc định (10s) hoặc dùng stream mode.

## D. Phần bổ sung (faillock, brute force web, chặn nhầm)

**26. CrowdSec đã chặn brute force rồi, sao còn cần `pam_faillock`?**
CrowdSec đếm theo **IP**, faillock đếm theo **tài khoản**. Kẻ tấn công đi chậm và luân phiên 3 IP (mỗi IP tối đa 2 lần thử, cách nhau 40s) thì không IP nào vượt ngưỡng `ssh-bf` hay `ssh-slow-bf`, nhưng tài khoản vẫn bị khóa sau 5 lần sai. TCVN 5.5.2.2(a) cũng yêu cầu vô hiệu hóa tài khoản. *Minh họa: `./scripts/lab.sh harden`.* Mặt trái: kẻ tấn công có thể cố tình khóa tài khoản người khác.

**27. Vì sao chỉ bật faillock và AllowUsers trên web2?**
Để giữ web1 làm kịch bản đối chứng "chỉ có CrowdSec" (KB1a cần tìm ra được mật khẩu khi ở simulation mode). Khi triển khai thật thì bật trên mọi máy.

**28. Brute force web được chặn thế nào? Sao cần thêm `limit_req`?**
nginx trả 401 khi sai mật khẩu, scenario tự viết `lab/http-auth-bf` đếm 401 theo IP và đường dẫn. Nhưng script gửi hàng trăm request/giây, nhanh hơn thời gian CrowdSec phản ứng (1–2s), nên phải có `limit_req` (2 req/s) để làm chậm. Kết hợp hai lớp thì kẻ tấn công chỉ thử được khoảng 10 mật khẩu.

**29. Có đo chặn nhầm không?**
Có, máy `user` (không whitelist) giả lập người dùng thật: duyệt web, tải trang nhiều tài nguyên, gõ sai mật khẩu SSH, và quét ngưỡng tốc độ để so với công thức leaky bucket 100/(R−10). Kết quả trong `docs/false-positive-results.md`.

**30. CrowdSec chỉ đọc log, vậy quét cổng SYN (không có log ứng dụng) thì sao?**
Ban đầu không phát hiện được (đã ghi trong hạn chế). Lab bổ sung: tường lửa nftables trên web1/web2 chỉ mở 22/80, gói SYN tới cổng khác bị drop và `log group 1`; `ulogd2` nhận qua NFLOG và gửi ra syslog; rsyslog ghi theo định dạng log kernel để parser `crowdsecurity/iptables-logs` đọc; scenario `iptables-scan-multi_ports` (15 cổng khác nhau, rò 5s) chặn IP. Phải dùng ulogd vì container không đọc được log kernel. *Minh họa: `./scripts/lab.sh attack portscan web1`.* Hạn chế: quét rất chậm vẫn lọt.

**31. Nếu kẻ tấn công cố tình đi "chậm & lén" để mỗi hành vi đều dưới ngưỡng thì sao? (correlation)**
Đây đúng là điểm yếu của mọi ngưỡng theo tốc độ: nếu dò dưới 15 cổng, sai SSH dưới 5 lần, dò web dưới 4 request thì không scenario đơn lẻ nào bắn. Nhóm viết scenario correlation `lab/multi-stage-attacker`: gom theo IP nguồn và dùng `distinct` đếm số **loại giai đoạn** khác nhau mà cùng một IP thực hiện — recon (`iptables_drop`), brute force (`ssh_failed-auth`), khai thác web (401/403/404). `capacity: 2` nên khi một IP chạm giai đoạn khác loại **thứ ba** thì xô tràn, sinh alert tin cậy cao. Profile `multi_stage_remediation` (đặt trước profile mặc định) cấm **4 giờ**. Ý tưởng: từng tầng "vô hình", nhưng nhìn tổng thể thì một IP chạm cả chuỗi tấn công (kill chain) chính là dấu hiệu rõ nhất. *Minh họa: `./scripts/lab.sh attack multi web1` — chỉ `lab/multi-stage-attacker` bắn, không scenario nào khác.*

