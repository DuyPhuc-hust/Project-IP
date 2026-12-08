#!/usr/bin/env bash
# Quay terminal của demo-video.sh thành MP4 (không tiếng) để ghép lời thuyết minh.
# Cần: asciinema (>=3), agg, ffmpeg.   Kết quả: video/crowdsec-demo.mp4 + video/moc-thoi-gian.txt
#   ./scripts/record-video.sh            PAUSE=8 (giây dừng cuối mỗi cảnh)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=video; mkdir -p "$OUT"
for t in asciinema agg ffmpeg; do command -v $t >/dev/null || { echo "thiếu $t"; exit 1; }; done
asciinema rec --overwrite -q --headless --window-size 120x36 \
  -c "env AUTO=1 PAUSE=${PAUSE:-8} TERM=xterm-256color ./scripts/demo-video.sh" "$OUT/demo.cast"
# --idle-time-limit 10: các đoạn chờ dài hơn 10s được rút xuống 10s
agg --cols 120 --rows 36 --font-size 20 --idle-time-limit 10 --theme monokai "$OUT/demo.cast" "$OUT/demo.gif"
ffmpeg -y -loglevel error -i "$OUT/demo.gif" -movflags +faststart -pix_fmt yuv420p \
  -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" -c:v libx264 -crf 23 -r 15 "$OUT/crowdsec-demo.mp4"
rm -f "$OUT/demo.gif"
python3 -I - "$OUT/demo.cast" > "$OUT/moc-thoi-gian.txt" <<'PY'
import json, re, sys
t = 0
for l in open(sys.argv[1]).read().splitlines()[1:]:
    e = json.loads(l); t += min(e[0], 10)
    if e[1] == 'o':
        for m in re.findall(r'\x1b\[1;36m  ([^\x1b]+)', e[2]):
            print(f"{int(t//60)}:{int(t%60):02d}  {m}")
print(f"{int(t//60)}:{int(t%60):02d}  (hết)")
PY
cat "$OUT/moc-thoi-gian.txt"; ls -lh "$OUT/crowdsec-demo.mp4"
