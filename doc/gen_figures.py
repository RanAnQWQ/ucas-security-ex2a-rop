#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成报告用的两张示意图（Pillow 绘制）。

注意两个坑：
  1. Consolas 没有中文字形，中英混排时必须按内容选字体，否则中文变方框；
  2. 箭头标签要放在各自线段的中点附近并错开，否则多条箭头会叠在一起。
"""
import math
import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
CN = r"C:\Windows\Fonts\msyh.ttc"
CN_BOLD = r"C:\Windows\Fonts\msyhbd.ttc"
MONO = r"C:\Windows\Fonts\consola.ttf"

BG = (255, 255, 255)
INK = (28, 32, 38)
GREY = (108, 116, 126)
LINE = (150, 158, 168)
RED = (176, 72, 72)
BLUE = (44, 74, 130)

FILL_FRAME = (238, 242, 247)
FILL_BUF = (255, 231, 231)
FILL_TARGET = (255, 209, 209)
FILL_SAFE = (226, 242, 232)
FILL_ACC = (230, 238, 250)


def is_ascii(s):
    return all(ord(c) < 128 for c in s)


def fnt(text, size, bold=False):
    """按内容挑字体：纯 ASCII 用等宽，含中文用雅黑。"""
    if is_ascii(text):
        return ImageFont.truetype(MONO, size)
    return ImageFont.truetype(CN_BOLD if bold else CN, size)


def box(d, xy, fill, outline=LINE, r=8, w=2):
    d.rounded_rectangle(xy, radius=r, fill=fill, outline=outline, width=w)


def ctext(d, xy, text, size, fill=INK, bold=False):
    font = fnt(text, size, bold)
    x0, y0, x1, y1 = xy
    l, t, r, b = d.textbbox((0, 0), text, font=font)
    d.text(((x0 + x1 - (r - l)) / 2 - l, (y0 + y1 - (b - t)) / 2 - t),
           text, font=font, fill=fill)


def ltext(d, xy, text, size, fill=INK, anchor="la", bold=False):
    d.text(xy, text, font=fnt(text, size, bold), fill=fill, anchor=anchor)


def arrow(d, p0, p1, color=(96, 104, 116), w=2, head=10):
    d.line([p0, p1], fill=color, width=w)
    x1, y1 = p1
    ang = math.atan2(y1 - p0[1], x1 - p0[0])
    for s in (+0.42, -0.42):
        d.line([(x1, y1),
                (x1 - head * math.cos(ang - s), y1 - head * math.sin(ang - s))],
               fill=color, width=w)


# ---------------------------------------------------------------- 图 1
def fig_stack(out):
    W, H = 1460, 660
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    ltext(d, (56, 34), "图 1   vuln() 栈帧与返回地址覆盖", 32, bold=True)

    BW, BH, GAP = 340, 78, 14

    def panel(x0, title, rows, note):
        ltext(d, (x0, 110), title, 23, fill=BLUE, bold=True)
        y = 158
        for label, sub, fill in rows:
            box(d, (x0, y, x0 + BW, y + BH), fill)
            ctext(d, (x0, y, x0 + BW, y + BH - 26 if sub else y + BH), label, 22)
            if sub:
                ctext(d, (x0, y + BH - 28, x0 + BW, y + BH - 4), sub, 18, GREY)
            y += BH + GAP
        for line in note:
            ltext(d, (x0, y + 8), line, 18, GREY)
            y += 28

    panel(70, "① 覆盖前：栈帧完好",
          [("调用者栈帧（main）", "", FILL_FRAME),
           ("返回地址", "0x080491e0", FILL_SAFE),
           ("saved ebp", "", FILL_FRAME),
           ("s[100]   <=  ebp - 0x6c", "", FILL_ACC)],
          ["返回地址属于 main，", "vuln 返回后程序正常继续。"])

    panel(800, "② 覆盖后：返回地址被改写",
          [("调用者栈帧（main）", "", FILL_FRAME),
           ("返回地址  ->  target", "0x0804918f", FILL_TARGET),
           ("saved ebp  ->  填充", "0x41414141", FILL_BUF),
           ("填充 108B  +  payload", "gets 写入 112 字节以上", FILL_BUF)],
          ["gets 不检查长度，一直写到返回地址；",
           "vuln 的 ret 把控制流交给 target。"])

    # 覆盖范围标注：只画在 ② 的左侧
    y_top = 158 + (BH + GAP)
    y_bot = 158 + 4 * (BH + GAP) - GAP
    xb = 780
    d.line([(xb, y_top), (xb, y_bot)], fill=RED, width=2)
    d.line([(xb - 7, y_top), (xb + 7, y_top)], fill=RED, width=2)
    d.line([(xb - 7, y_bot), (xb + 7, y_bot)], fill=RED, width=2)
    ltext(d, (xb - 14, (y_top + y_bot) / 2), "112 字节", 17, RED, anchor="rm")

    ltext(d, (56, 600), "注：ebp - s = 0x6c = 108 字节，再加 4 字节 saved ebp，"
                        "覆盖到返回地址共需 112 字节。", 18, GREY)

    img.save(out)
    print("[+]", out)


# ---------------------------------------------------------------- 图 2
def fig_dlresolve(out):
    W, H = 1460, 780
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)

    ltext(d, (54, 32), "图 2   ret2dlresolve：.bss 中的伪造结构与三段偏移", 32, bold=True)

    # 左右两列，按"目标顺序"排列，避免箭头交叉
    left = [(".dynstr", "字符串表", "0x08048290", "+0x4b70", 158),
            (".dynsym", "每项 16 字节", "0x08048210", "+1216*16 = +0x4c00", 286),
            (".rel.plt", "DT_JMPREL", "0x0804834c", "+0x4ad4", 414)]
    right = [("\"system\\0\"", "0x0804ce00", FILL_SAFE, 158),
             ("Elf32_Sym（16B）  st_name = 0x4b70", "0x0804ce10", FILL_ACC, 286),
             ("Elf32_Rel（8B）  r_offset=0x0804ce00  r_info=0x0004c007",
              "0x0804ce20", FILL_TARGET, 414)]

    RX0, RX1, BH = 660, 1400, 80

    for name, sub, addr, delta, y in left:
        box(d, (56, y, 330, y + BH), FILL_FRAME)
        ctext(d, (56, y + 4, 330, y + 36), name, 21, bold=True)
        ctext(d, (56, y + 34, 330, y + 56), sub, 16, GREY)
        ctext(d, (56, y + 56, 330, y + 78), addr, 17, GREY)

    for text, addr, fill, y in right:
        box(d, (RX0, y, RX1, y + BH), fill)
        ctext(d, (RX0, y + 6, RX1, y + 44), text, 20)
        ctext(d, (RX0, y + 44, RX1, y + 72), addr, 18, GREY)

    # 参数块
    box(d, (RX0, 542, RX1, 542 + BH), FILL_SAFE)
    ctext(d, (RX0, 550, RX1, 586), "\"/bin/sh\\0\"   （system 的参数）", 20)
    ctext(d, (RX0, 586, RX1, 612), "0x0804ce28", 18, GREY)

    for i in range(3):
        y0 = left[i][4] + BH // 2
        y1 = right[i][3] + BH // 2
        arrow(d, (338, y0), (RX0 - 8, y1))
        ltext(d, (352, y0 - 26), left[i][3], 17, RED)

    # 说明
    notes = [
        "三段偏移都从真实段基址出发，指向 .bss 中我们写入的伪造数据；",
        "解析器不做边界检查，越界下标在算术上「看起来合理」；",
        "ld.so 拿 st_name 指向的 \"system\" 去查真实 libc，把地址写回 r_offset 并跳过去。",
    ]
    y = 648
    for line in notes:
        ltext(d, (54, y), line, 17, GREY)
        y += 26

    img.save(out)
    print("[+]", out)


if __name__ == "__main__":
    fig_stack(os.path.join(HERE, "fig1_stack.png"))
    fig_dlresolve(os.path.join(HERE, "fig2_dlresolve.png"))
