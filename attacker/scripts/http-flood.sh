#!/usr/bin/env bash
# Gửi request tốc độ cao để kích hoạt scenario giới hạn tốc độ lab/http-flood
# (ngưỡng: burst 100 request, duy trì 10 req/s).
set -u
TARGET=${1:-web1}
DURATION=${2:-30}

echo "[*] $(date +%T) HTTP flood http://${TARGET}/ trong ${DURATION}s, mỗi đợt 50 request song song"
end=$((SECONDS + DURATION))
while [ $SECONDS -lt $end ]; do
  ok=$(seq 1 50 | xargs -P 25 -I{} curl -s -o /dev/null -m 1 -w '%{http_code}\n' "http://${TARGET}/" | grep -c '^200$')
  echo "    $(date +%T) gửi 50 request -> ${ok} thành công (HTTP 200)"
done
