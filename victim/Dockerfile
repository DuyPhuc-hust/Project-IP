# Máy chủ nạn nhân: OpenSSH + Nginx + CrowdSec firewall bouncer (nftables)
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

COPY sshd-lab.conf      /etc/ssh/sshd_config.d/lab.conf
COPY rsyslog-lab.conf   /etc/rsyslog.d/10-lab.conf
COPY nginx-site.conf    /etc/nginx/conf.d/lab.conf
COPY html/              /var/www/html/
COPY bouncer.yaml.tpl   /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.tpl
COPY entrypoint.sh      /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
