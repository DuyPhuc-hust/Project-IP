# Máy chủ nạn nhân: OpenSSH + Nginx + CrowdSec bouncer (nftables, nginx/AppSec) hoặc Fail2ban
FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server nginx rsyslog tzdata nftables iproute2 procps curl ca-certificates gnupg \
 && curl -fsSL https://install.crowdsec.net | bash \
 && apt-get install -y --no-install-recommends crowdsec-firewall-bouncer-nftables \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
 && rm -f /etc/nginx/sites-enabled/default

# Tài khoản thử nghiệm:
#  - admin   : mật khẩu yếu, có trong wordlist của attacker (để thấy CrowdSec cắt cuộc tấn công)
#  - student : mật khẩu mạnh
RUN useradd -m -s /bin/bash admin   && echo 'admin:qwerty@123' | chpasswd \
 && useradd -m -s /bin/bash student && echo 'student:N3xtGen-Lab#2026' | chpasswd

# Lớp bổ sung (tách riêng để không phải tải lại lớp trên):
#  - crowdsec-nginx-bouncer: bouncer lớp HTTP (Lua) + chuyển tiếp request sang CrowdSec AppSec (WAF)
#  - fail2ban: dùng cho máy web3 để so sánh với giải pháp truyền thống
RUN apt-get update \
 && apt-get install -y --no-install-recommends lua-cjson crowdsec-nginx-bouncer fail2ban python3-systemd- \
 && rm -rf /var/lib/apt/lists/*

# Lớp bổ sung 2: ulogd2 chuyển log tường lửa (NFLOG) ra syslog -> CrowdSec phát hiện quét cổng
RUN apt-get update \
 && apt-get install -y --no-install-recommends ulogd2 \
 && rm -rf /var/lib/apt/lists/*

COPY sshd-lab.conf      /etc/ssh/sshd_config.d/lab.conf
COPY rsyslog-lab.conf   /etc/rsyslog.d/10-lab.conf
COPY nginx-site.conf    /etc/nginx/conf.d/lab.conf
COPY html/              /var/www/html/
COPY bouncer.yaml.tpl   /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.tpl
COPY fail2ban-jail.local /etc/fail2ban/jail.local
COPY ulogd-lab.conf.tpl /etc/ulogd-lab.conf.tpl
COPY labfw.nft          /etc/labfw.nft
COPY faillock.conf     /etc/security/faillock.conf
COPY pam-common-auth-faillock /etc/pam.d/common-auth.faillock
COPY entrypoint.sh      /entrypoint.sh
# Trang /admin/ dùng HTTP Basic Auth (kịch bản brute force đăng nhập web).
# Tài khoản webadmin, mật khẩu yếu "freedom" nằm ở dòng 70 của wordlist.
RUN chmod +x /entrypoint.sh \
 && printf 'webadmin:%s\n' "$(openssl passwd -apr1 'freedom')" > /etc/nginx/htpasswd \
 && chmod 644 /etc/nginx/htpasswd

EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
