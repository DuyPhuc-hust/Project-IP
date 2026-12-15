#!/usr/bin/env bash
# Thử đăng nhập SSH đúng 1 lần. Tham số: <target> <user> <mật khẩu>
t=$1; u=$2; pw=$3
sshpass -p "$pw" ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
  -o ConnectTimeout=4 "${u}@${t}" true >/dev/null 2>/tmp/login-err.$$
rc=$?; err=$(cat /tmp/login-err.$$); rm -f /tmp/login-err.$$
if [ "${EN:-0}" = 1 ]; then
  if [ $rc -eq 0 ]; then r="LOGIN SUCCESS"
  elif [ $rc -eq 5 ] || echo "$err" | grep -q 'Permission denied'; then r="denied (Permission denied)"
  else r="no connection (blocked?)"; fi
  printf '%-9s -> %s@%s  password %-18s : %s\n' "$(hostname)" "$u" "$t" "'$pw'" "$r"
else
  if [ $rc -eq 0 ]; then r="ĐĂNG NHẬP THÀNH CÔNG"
  elif [ $rc -eq 5 ] || echo "$err" | grep -q 'Permission denied'; then r="bị từ chối (Permission denied)"
  else r="không kết nối được (bị chặn?)"; fi
  printf '%-9s -> %s@%s  mật khẩu %-18s : %s\n' "$(hostname)" "$u" "$t" "'$pw'" "$r"
fi
