#!/bin/bash
# 真实抓屏录制：Xvfb 虚拟屏 -> xterm 跑 demo.sh -> ffmpeg x11grab 抓屏幕
set -u

DISP=:99
OUT=${OUT:-/rec/play.mp4}
GEOM=${GEOM:-116x32+0+0}
FS=${FS:-13}

export DISPLAY=$DISP

Xvfb $DISP -screen 0 1280x720x24 -ac >/tmp/xvfb.log 2>&1 &
XPID=$!
sleep 2

# 先起终端，让首屏内容画出来，再开始抓屏
xterm -geometry "$GEOM" -b 0 \
      -fa "DejaVu Sans Mono" -fd "WenQuanYi Zen Hei" -fs "$FS" \
      -bg "#1c1e22" -fg "#d6dbe2" \
      -e bash /rec/demo.sh &
XTERM_PID=$!
sleep 1.2

ffmpeg -y -f x11grab -draw_mouse 0 -video_size 1280x720 -framerate 20 -i ${DISP}.0 \
       -c:v libx264 -preset veryfast -crf 20 -pix_fmt yuv420p \
       "$OUT" >/tmp/ffmpeg.log 2>&1 &
FF_PID=$!

# 终端程序结束 = demo 跑完
wait $XTERM_PID
echo "[*] 终端会话结束，再录 2 秒收尾"
sleep 2

kill -INT $FF_PID 2>/dev/null
wait $FF_PID 2>/dev/null

kill $XPID 2>/dev/null

echo "[*] ffmpeg 日志尾部："
tail -3 /tmp/ffmpeg.log
ls -l "$OUT" 2>/dev/null || echo "[!] 没有生成视频"
