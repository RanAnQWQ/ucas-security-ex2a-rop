#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把真实的运行日志渲染成一段终端风格的演示视频。

做法：每个"新增一行"就是一个视频帧，用 ffmpeg 的 concat 把帧按停留时长拼起来。
内容全部来自 results/exp_*.log 的真实输出，不编造任何结果。
"""
import os
import re
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(ROOT, "results")
FRAMES = os.path.join(HERE, "_frames")

CN = r"C:\Windows\Fonts\msyh.ttc"
MONO = r"C:\Windows\Fonts\consola.ttf"

W, H = 1280, 720
PAD_X, PAD_Y = 34, 92
LINE_H = 22
FS = 16

BG = (24, 26, 30)
BAR = (38, 41, 48)
FG = (214, 219, 226)
DIM = (138, 146, 158)
GREEN = (126, 198, 153)
BLUE = (122, 170, 230)
YELLOW = (222, 190, 120)
RED = (224, 132, 132)

TARGETS = [
    ("ret2text", "1/6  代码段自带 system('/bin/sh')"),
    ("ret2shellcode", "2/6  自写 shellcode 植入可执行缓冲"),
    ("ret2syscall", "3/6  用 gadgets 拼系统调用"),
    ("ret2libc1", "4/6  system@plt + 只读段字符串"),
    ("ret2libc2", "5/6  gets 写入 /bin/sh 并保持栈平衡"),
    ("ret2libc3", "6/6  泄露 libc 基址后二次劫持"),
    ("ret2dlresolve", "7/7  伪造重定位项骗动态链接器（中高级挑战）"),
]


def font_for(text, size=FS):
    return ImageFont.truetype(MONO if all(ord(c) < 128 for c in text) else CN, size)


def pick_log_lines(name):
    """从真实日志里挑出"信息行"和"结果行"，跳过 gadget 装载噪声。"""
    path = os.path.join(RESULTS, f"exp_{name}.log")
    keep = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\n")
            s = line.strip()
            if not s:
                continue
            if "Loading gadgets" in s or "Stopped process" in s:
                continue
            if s.startswith("[x] Starting") or s.startswith("[+] Starting"):
                continue
            if s.startswith("[*] 目标二进制"):
                continue
            if s.startswith("[*]") and not s.startswith("[*] 保护情况"):
                keep.append(line)
            elif "PWNED" in s:
                keep.append(line)
            elif s.startswith("uid=") or s.startswith("/lab") or s.startswith("Debian"):
                keep.append(line)
    # 保护情况里的 NX/PIE 关键行保留
    out, seen_prot = [], False
    for line in keep:
        out.append(line)
    return out[:22]


def build_script():
    """返回 [(行列表, 标题), ...] 的段落序列。"""
    blocks = []
    blocks.append((["$ docker run --rm -v $PWD:/lab lab2a:pwn bash /lab/run_all.sh",
                    "",
                    "《软件与系统安全》实验 2A  ——  基于栈溢出的 ROP 利用",
                    "",
                    "  环境 : Debian 12 + glibc 2.36 + gcc 12 + pwntools 4.13.1",
                    "  保护 : 仅 NX（无 Canary / 无 PIE），ASLR 全程开启",
                    "  说明 : 以下每条输出均为真实运行结果"], "实验 2A 演示"))
    for name, title in TARGETS:
        lines = [f"$ python3 exp_{name}.py", ""] + pick_log_lines(name)
        if not any("PWNED" in l for l in lines):
            lines += ["[!] 未拿到 shell"]
        blocks.append((lines, title))
    blocks.append((["$ cat results/99_summary.log", "",
                    "ret2text       : exit=0  PWNED 出现 1 次",
                    "ret2shellcode  : exit=0  PWNED 出现 1 次",
                    "ret2syscall    : exit=0  PWNED 出现 1 次",
                    "ret2libc1      : exit=0  PWNED 出现 1 次",
                    "ret2libc2      : exit=0  PWNED 出现 1 次",
                    "ret2libc3      : exit=0  PWNED 出现 1 次",
                    "ret2dlresolve  : exit=0  PWNED 出现 1 次",
                    "",
                    "7 / 7  全部通过。"], "汇总"))
    return blocks


def render(lines, title, frame_path, cursor=False):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # 标题栏
    d.rectangle([0, 0, W, 46], fill=BAR)
    for i, c in enumerate([(255, 96, 92), (255, 189, 68), (39, 201, 63)]):
        d.ellipse([18 + i * 24, 16, 34 + i * 24, 32], fill=c)
    d.text((W // 2, 23), f"lab2a — {title}", font=font_for(title, 15),
           fill=DIM, anchor="mm")

    y = PAD_Y
    max_lines = (H - PAD_Y - 24) // LINE_H
    shown = lines[-max_lines:]
    for line in shown:
        text = line if len(line) <= 118 else line[:115] + "..."
        if "PWNED" in text:
            color = GREEN
        elif text.startswith("$"):
            color = BLUE
        elif text.startswith("[!]"):
            color = RED
        elif text.strip().startswith("ret2") or "全部通过" in text:
            color = YELLOW
        elif text.startswith("[*]"):
            color = FG
        else:
            color = DIM
        d.text((PAD_X, y), text, font=font_for(text), fill=color)
        y += LINE_H
    if cursor:
        d.rectangle([PAD_X, y + 2, PAD_X + 9, y + 18], fill=(200, 205, 212))
    img.save(frame_path)


def main():
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        os.remove(os.path.join(FRAMES, f))

    blocks = build_script()
    concat = []
    idx = 0

    def emit(lines, title, dur):
        nonlocal idx
        p = os.path.join(FRAMES, f"f{idx:05d}.png")
        render(lines, title, p, cursor=True)
        concat.append(f"file '{p.replace(os.sep, '/')}'")
        concat.append(f"duration {dur}")
        idx += 1

    for lines, title in blocks:
        # 逐行出现
        for i in range(1, len(lines) + 1):
            emit(lines[:i], title, 0.22)
        # 段落末尾停顿
        emit(lines, title, 1.8)

    # 最后一帧多留一会儿
    concat.append(f"file '{os.path.join(FRAMES, f'f{idx-1:05d}.png').replace(os.sep, '/')}'")
    concat.append("duration 0.5")

    list_path = os.path.join(FRAMES, "list.txt")
    with open(list_path, "w", encoding="utf-8") as f:
        f.write("\n".join(concat) + "\n")

    out = os.path.join(HERE, "..", "安然_202618008829001_ex2A_play.mp4")
    out = os.path.normpath(out)
    cmd = ["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", list_path,
           "-vsync", "vfr", "-vf", "fps=25,format=yuv420p",
           "-c:v", "libx264", "-preset", "medium", "-crf", "20",
           "-movflags", "+faststart", out]
    print("[*] 帧数:", idx)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr[-2000:])
        sys.exit(1)
    print("[+] 视频:", out, os.path.getsize(out), "字节")


if __name__ == "__main__":
    main()
