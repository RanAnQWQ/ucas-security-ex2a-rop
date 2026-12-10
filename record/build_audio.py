#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
两阶段处理解说音频：

  tts  阶段：把 narration.py 里的文字合成语音，量出每段时长，
            写出 pace.tsv（id, pre 秒数, post 秒数）供 demo_paced.sh 使用。

  mux  阶段：录制完成后，按 _timeline.tsv 里的真实时间戳把每段语音
            贴在对应的视频时刻上，生成音轨并合进 mp4。

用法：
  python build_audio.py tts
  python build_audio.py mux --video desktop_play_paced.mp4 --out play_final.mp4
"""
import argparse
import asyncio
import os
import subprocess
import sys
import wave

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import edge_tts                                    # noqa: E402
from narration import NARRATION                    # noqa: E402

AUDIO_DIR = os.path.join(HERE, "_audio")
PACE = os.path.join(HERE, "pace.tsv")
TIMELINE = os.path.join(HERE, "_timeline.tsv")
T0_FILE = os.path.join(HERE, "_t0.txt")

DEFAULT_VOICE = os.environ.get("NARR_VOICE", "zh-CN-XiaoxiaoNeural")
DEFAULT_RATE = os.environ.get("NARR_RATE", "+0%")
SR = 44100
# ffmpeg 从启动到真正抓到第一帧有几百毫秒延迟，留给音频对齐一个常量修正
FFMPEG_START_LAG = 0.35


def mp3_to_wav(mp3, wav):
    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-i", mp3,
         "-ar", str(SR), "-ac", "1", "-acodec", "pcm_s16le", wav],
        check=True)


def wav_samples(path):
    with wave.open(path, "rb") as f:
        assert f.getnchannels() == 1 and f.getsampwidth() == 2
        data = f.readframes(f.getnframes())
        rate = f.getframerate()
    return np.frombuffer(data, dtype="<i2").astype(np.int32), rate


def wav_duration(path):
    with wave.open(path, "rb") as f:
        return f.getnframes() / f.getframerate()


async def synth(text, out_mp3, voice, rate):
    comm = edge_tts.Communicate(text, voice, rate=rate)
    await comm.save(out_mp3)


# ------------------------------------------------------------------ tts
def phase_tts(voice, rate, margin):
    os.makedirs(AUDIO_DIR, exist_ok=True)
    rows = []
    total = 0.0
    for ch in NARRATION:
        durs = {}
        for kind in ("pre", "post"):
            text = ch.get(kind, "")
            wav = os.path.join(AUDIO_DIR, f"{ch['id']}_{kind}.wav")
            if not text:
                durs[kind] = 0.0
                continue
            mp3 = os.path.join(AUDIO_DIR, f"{ch['id']}_{kind}.mp3")
            asyncio.run(synth(text, mp3, voice, rate))
            mp3_to_wav(mp3, wav)
            durs[kind] = wav_duration(wav)
        rows.append((ch["id"], durs["pre"], durs["post"]))
        total += durs["pre"] + durs["post"]
        print(f"  {ch['id']:8s} pre={durs['pre']:6.2f}s  post={durs['post']:6.2f}s")

    # 注意 newline="\n"：Windows 上文本模式会把 \n 转成 \r\n，
    # 而容器里的 awk/sleep 会把这个 \r 当成字段内容，导致 sleep "16.27\r" 报错。
    with open(PACE, "w", encoding="utf-8", newline="\n") as f:
        for cid, pre, post in rows:
            # 每段后面留一点余量，避免语音刚结束画面就跳走
            f.write(f"{cid}\t{pre + margin:.2f}\t{post + margin:.2f}\n")
    print(f"\n[+] pace.tsv 已写出，纯语音总长 {total:.1f} 秒（约 {total/60:.1f} 分钟）")
    print(f"[+] 音频目录 {AUDIO_DIR}")


# ------------------------------------------------------------------ script
def phase_script(out_md=None):
    """把解说稿连同每段时长导出成 markdown，方便换成真人录音。"""
    out_md = out_md or os.path.join(HERE, "narration_script.md")
    pace = {}
    if os.path.exists(PACE):
        for line in open(PACE, encoding="utf-8"):
            p = line.strip().replace("\r", "").split("\t")
            if len(p) == 3:
                pace[p[0]] = (p[1], p[2])

    lines = ["# 实验 2A 演示视频 · 解说稿", "",
             "上表时长来自本稿对应的 TTS 语音；换成真人录音时按同样节奏念即可。", ""]
    clock = 0.0
    for ch in NARRATION:
        pre, post = pace.get(ch["id"], ("0", "0"))
        lines.append(f"## {ch['id']}")
        for kind, dur in (("pre", pre), ("post", post)):
            text = ch.get(kind, "")
            if not text:
                continue
            lines.append(f"- **{kind}（{float(dur) - 0.6:.1f} 秒）**：{text}")
            clock += float(dur)
        lines.append("")
    lines.append(f"合计约 {clock/60:.1f} 分钟。")
    with open(out_md, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    print(f"[+] {out_md}")


# ------------------------------------------------------------------ mux
def phase_mux(video, out, gap, tail):
    if not os.path.exists(T0_FILE):
        sys.exit("[!] 缺少 _t0.txt")
    if not os.path.exists(TIMELINE):
        sys.exit("[!] 缺少 _timeline.tsv")

    t0 = float(open(T0_FILE, encoding="utf-8").read().strip()) / 1000.0

    events = {}
    for line in open(TIMELINE, encoding="utf-8"):
        parts = line.strip().split("\t")
        if len(parts) != 3:
            continue
        cid, kind, ms = parts
        events.setdefault(cid, {})[kind] = float(ms) / 1000.0 - t0 - FFMPEG_START_LAG

    vdur = float(subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration",
         "-of", "default=nw=1:nk=1", video],
        capture_output=True, text=True, check=True).stdout.strip())

    total = int((vdur + tail) * SR)
    track = np.zeros(total, dtype=np.int32)
    placed = []

    for ch in NARRATION:
        cid = ch["id"]
        ev = events.get(cid)
        if not ev:
            print(f"  [!] 时间轴里没有 {cid}，跳过")
            continue
        for kind, anchor in (("pre", "CHAPTER_START"), ("post", "CMD_DONE")):
            if not ch.get(kind):
                continue
            wav = os.path.join(AUDIO_DIR, f"{cid}_{kind}.wav")
            if not os.path.exists(wav):
                continue
            clip, _ = wav_samples(wav)
            start = ev.get(anchor)
            if start is None:
                continue
            start = max(0.0, start + (gap if kind == "post" else 0.0))
            i0 = int(start * SR)
            i1 = min(i0 + len(clip), total)
            track[i0:i1] += clip[: i1 - i0]
            placed.append((cid, kind, start, len(clip) / SR))

    peak = int(np.abs(track).max())
    if peak > 32000:
        track = (track * (32000.0 / peak)).astype(np.int32)
    print(f"[*] 语音片段 {len(placed)} 段，音频峰值 {peak}")
    for cid, kind, st, du in placed:
        print(f"    {cid:8s} {kind:4s} @ {st:7.2f}s  ({du:.2f}s)")

    wav_out = os.path.join(HERE, "_narration.wav")
    with wave.open(wav_out, "wb") as f:
        f.setnchannels(1)
        f.setsampwidth(2)
        f.setframerate(SR)
        f.writeframes(track.astype("<i2").tobytes())

    subprocess.run(
        ["ffmpeg", "-y", "-v", "error", "-i", video, "-i", wav_out,
         "-c:v", "copy", "-c:a", "aac", "-b:a", "96k", "-shortest",
         "-movflags", "+faststart", out], check=True)
    print(f"[+] 输出 {out}  ({os.path.getsize(out)/1024/1024:.2f} MB)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["tts", "mux", "script"])
    ap.add_argument("--voice", default=DEFAULT_VOICE)
    ap.add_argument("--rate", default=DEFAULT_RATE)
    ap.add_argument("--margin", type=float, default=0.6, help="每段语音后的停顿余量")
    ap.add_argument("--gap", type=float, default=0.15, help="post 语音相对输出的延迟")
    ap.add_argument("--tail", type=float, default=1.0, help="音轨比视频多留的长度")
    ap.add_argument("--video", default=os.path.join(HERE, "desktop_play_paced.mp4"))
    ap.add_argument("--out", default=os.path.join(HERE, "play_final.mp4"))
    a = ap.parse_args()

    if a.phase == "script":
        phase_script()
    elif a.phase == "tts":
        phase_tts(a.voice, a.rate, a.margin)
    else:
        phase_mux(a.video, a.out, a.gap, a.tail)
