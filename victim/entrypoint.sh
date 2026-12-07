#!/usr/bin/env bash
# PROTECTION=crowdsec : firewall bouncer (nftables) + nginx bouncer (Lua) chuyển request sang CrowdSec AppSec
# PROTECTION=fail2ban : chỉ Fail2ban (jail sshd) - máy đối chứng web3
# PROTECTION=none     : không bảo vệ
set -euo pipefail
PROTECTION=${PROTECTION:-crowdsec}

mkdir -p /var/log/lab /run/sshd
touch /var/log/lab/auth.log /var/log/lab/nginx-access.log /var/log/lab/nginx-error.log /var/log/lab/fw.log

if [ "$PROTECTION" = crowdsec ]; then
  : "${LAPI_URL:?LAPI_URL is required}"
  : "${BOUNCER_KEY:?BOUNCER_KEY is required}"
  : "${NGINX_BOUNCER_KEY:?NGINX_BOUNCER_KEY is required}"

  # Firewall bouncer: sinh cấu hình từ template
  CONF=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
  sed -e "s|__LAPI_URL__|${LAPI_URL}|" -e "s|__BOUNCER_KEY__|${BOUNCER_KEY}|" "${CONF}.tpl" > "$CONF"
  chmod 600 "$CONF"

  # Nginx bouncer: hỏi LAPI theo IP + gửi từng request sang AppSec để kiểm tra nội dung (WAF)
  NCONF=/etc/crowdsec/bouncers/crowdsec-nginx-bouncer.conf
  sed -i -e "s|^API_URL=.*|API_URL=${LAPI_URL}|" \
         -e "s|^API_KEY=.*|API_KEY=${NGINX_BOUNCER_KEY}|" \
         -e "s|^APPSEC_URL=.*|APPSEC_URL=${APPSEC_URL:-}|" \
         -e "s|^APPSEC_FAILURE_ACTION=.*|APPSEC_FAILURE_ACTION=passthrough|" "$NCONF"

  # Tường lửa máy chủ + log gói bị chặn (phát hiện quét cổng)
  nft delete table inet labfw 2>/dev/null || true
  nft -f /etc/labfw.nft
  PLUGDIR=$(dirname "$(ls /usr/lib/*/ulogd/ulogd_inppkt_NFLOG.so | head -1)")
  sed "s|__PLUGDIR__|${PLUGDIR}|" /etc/ulogd-lab.conf.tpl > /etc/ulogd-lab.conf
  START_ULOGD=1
else
  rm -f /etc/nginx/conf.d/crowdsec_nginx.conf
fi

# HARDEN=1 (web2): bổ sung kiểm soát theo TCVN 11930:2017 mà CrowdSec không làm được
#  - 7.2.2.1(đ): pam_faillock khóa TÀI KHOẢN sau 5 lần sai (không phụ thuộc IP)
#  - 7.2.2.2(d): tài khoản quản trị "admin" chỉ được SSH từ máy quản trị
if [ "${HARDEN:-0}" = 1 ]; then
  cp /etc/pam.d/common-auth.faillock /etc/pam.d/common-auth
  grep -q pam_faillock /etc/pam.d/common-account || echo 'account required pam_faillock.so' >> /etc/pam.d/common-account
  mkdir -p /var/run/faillock
  echo "AllowUsers admin@${ADMIN_IP:-10.88.0.5} student" > /etc/ssh/sshd_config.d/harden.conf
  echo "[entrypoint] $(hostname): HARDEN=1 (pam_faillock + AllowUsers admin@${ADMIN_IP:-10.88.0.5})"
else
  rm -f /etc/ssh/sshd_config.d/harden.conf
fi

rm -f /run/rsyslogd.pid
rsyslogd
if [ "${START_ULOGD:-0}" = 1 ]; then ulogd -d -c /etc/ulogd-lab.conf; fi
/usr/sbin/sshd
nginx

case "$PROTECTION" in
  crowdsec)
    echo "[entrypoint] $(hostname): CrowdSec mode (firewall + nginx/AppSec bouncer) -> ${LAPI_URL}"
    # Firewall bouncer chạy foreground; lỗi hoặc LAPI chưa sẵn sàng thì thử lại
    while true; do
      crowdsec-firewall-bouncer -c "$CONF" || true
      echo "[entrypoint] bouncer exited, restarting in 3s" >&2
      sleep 3
    done ;;
  fail2ban)
    echo "[entrypoint] $(hostname): Fail2ban mode"
    mkdir -p /run/fail2ban
    rm -f /run/fail2ban/fail2ban.sock
    exec fail2ban-server -xf start ;;
  *)
    echo "[entrypoint] $(hostname): no protection"
    exec sleep infinity ;;
esac
