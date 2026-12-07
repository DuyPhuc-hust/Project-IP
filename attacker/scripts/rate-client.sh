#!/usr/bin/env bash
# Gửi request với tốc độ cố định. Tham số: <target> <request/giây> <số giây> [đường dẫn]
# In mỗi giây một dòng: "<giây> <số 200> <số lỗi>"
t=$1; r=$2; d=$3; p=${4:-/}
for i in $(seq 1 "$d"); do
  s=$(date +%s%N)
  res=$(seq "$r" | xargs -P "$r" -I{} curl -s -o /dev/null -m 2 -w '%{http_code}\n' "http://${t}${p}")
  ok=$(echo "$res" | grep -c '^200$'); echo "$i $ok $((r-ok))"
  e=$(( ($(date +%s%N) - s) / 1000000 )); [ "$e" -lt 1000 ] && sleep "0.$(printf '%03d' $((1000-e)))"
done
