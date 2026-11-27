#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
直接在可执行段的机器码里扫描指定的字节序列，绕过 ROPgadget 的语义过滤。

用途：当语义数据库里找不到干净 gadget 时（例如本实验的 `pop edx; ret`），
直接按字节找是最可靠的办法。

用法：python3 tools/scan_bytes.py [目标二进制]
"""
import os
import sys

from pwn import ELF, context

context.log_level = "error"

CANDIDATES = {
    "pop edx; ret":       b"\x5a\xc3",
    "xor edx, edx; ret":  b"\x31\xd2\xc3",
    "cdq; ret":           b"\x99\xc3",
    "popad; ret":         b"\x61\xc3",
    "xchg eax, edx; ret": b"\x92\xc3",
    "xor edx, edx (any)": b"\x31\xd2",
    "cdq (any)":          b"\x99",
}

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "..", "targets", "ret2syscall")

e = ELF(BIN, checksec=False)
segs = [s for s in e.segments
        if s.header.p_type == "PT_LOAD" and (s.header.p_flags & 1)]
print(f"目标: {BIN}")
print(f"可执行段数: {len(segs)}")

for name, pat in CANDIDATES.items():
    hits = []
    for seg in segs:
        data = e.read(seg.header.p_vaddr, seg.header.p_memsz)
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            hits.append(seg.header.p_vaddr + i)
            start = i + 1
            if len(hits) > 6:
                break
    shown = ", ".join(hex(h) for h in hits[:6]) if hits else "NONE"
    print(f"{name:26s} 命中 {len(hits):3d} 处   前三: {shown}")
