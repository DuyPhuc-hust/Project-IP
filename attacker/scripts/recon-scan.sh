#!/usr/bin/env bash
# Dò quét: quét dịch vụ + dò thư mục/tệp nhạy cảm trên web server.
set -u
TARGET=${1:-web1}
EN=${EN:-0}

echo "[*] $(date +%T) 1) nmap service scan ${TARGET}"
nmap -Pn -sV -p 22,80 --host-timeout 30s "$TARGET"

if [ "$EN" = 1 ]; then echo "[*] $(date +%T) 2) probe sensitive files/dirs (like dirb/nikto)"
else echo "[*] $(date +%T) 2) dò tệp/thư mục nhạy cảm (giống dirb/nikto)"; fi
paths=(.env .git/config .git/HEAD wp-login.php wp-config.php.bak admin/ phpmyadmin/ backup.zip
       backup.sql config.php.bak server-status .htpasswd db.sql shell.php cgi-bin/test.cgi
       .aws/credentials actuator/env api/v1/users manager/html login.php xmlrpc.php .DS_Store
       etc/passwd console/ debug/ vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php)
for p in "${paths[@]}"; do
  code=$(curl -s -o /dev/null -m 3 -w '%{http_code}' -A 'Mozilla/5.00 (Nikto/2.5.0)' "http://${TARGET}/${p}")
  echo "    $(date +%T) /${p} -> ${code}"
done

echo "[*] $(date +%T) 3) nmap NSE http-enum"
nmap -Pn -p 80 --script http-enum --host-timeout 20s "$TARGET" | tail -n 5
