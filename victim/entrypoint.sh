#!/usr/bin/env bash
set -euo pipefail

: "${LAPI_URL:?LAPI_URL is required}"
: "${BOUNCER_KEY:?BOUNCER_KEY is required}"

mkdir -p /var/log/lab /run/sshd
touch /var/log/lab/auth.log /var/log/lab/nginx-access.log /var/log/lab/nginx-error.log

# Sinh cấu hình bouncer từ template
CONF=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
sed -e "s|__LAPI_URL__|${LAPI_URL}|" -e "s|__BOUNCER_KEY__|${BOUNCER_KEY}|" "${CONF}.tpl" > "$CONF"
chmod 600 "$CONF"

rm -f /run/rsyslogd.pid
rsyslogd
/usr/sbin/sshd
nginx

echo "[entrypoint] $(hostname): sshd, nginx started; starting firewall bouncer -> ${LAPI_URL}"

# Bouncer chạy foreground; nếu LAPI chưa sẵn sàng hoặc bouncer lỗi thì thử lại
while true; do
  crowdsec-firewall-bouncer -c "$CONF" || true
  echo "[entrypoint] bouncer exited, restarting in 3s" >&2
  sleep 3
done
