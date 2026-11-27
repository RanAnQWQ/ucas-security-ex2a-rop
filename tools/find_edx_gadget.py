#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
找"安全的 edx 清零 gadget"。

判定标准：从 xor edx,edx / cdq / pop edx 起，向后最多 6 条指令内遇到 ret，
且中间指令都无副作用（不写内存、不跳转）。

另外检查 gadget 地址是否含 0x0a —— payload 经 gets 输入，0x0a 会被当成换行截断，
地址里带 0x0a 的 gadget 根本发不出去。

用法：python3 tools/find_edx_gadget.py [目标二进制]
"""
import os
import sys

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from pwn import ELF, context

context.log_level = "error"

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "..", "targets", "ret2syscall")

e = ELF(BIN, checksec=False)
md = Cs(CS_ARCH_X86, CS_MODE_32)

SAFE = ("nop", "push", "pop", "inc", "dec", "mov", "lea", "test",
        "and", "or", "xor", "add", "sub", "cmp", "cdq", "cwd", "xchg")


def bad_addr(a):
    return 0x0A in a.to_bytes(4, "little")


def collect(pattern, label, maxins=6):
    out = []
    for seg in e.segments:
        if seg.header.p_type != "PT_LOAD" or not (seg.header.p_flags & 1):
            continue
        base = seg.header.p_vaddr
        data = e.read(base, seg.header.p_memsz)
        start = 0
        while True:
            i = data.find(pattern, start)
            if i < 0:
                break
            start = i + 1
            addr = base + i
            insns, ok = [], False
            for ins in md.disasm(data[i:i + 40], addr):
                insns.append(ins)
                if ins.mnemonic == "ret":
                    ok = True
                    break
                if len(insns) > maxins:
                    break
                if ins.mnemonic not in SAFE:
                    break
                if "[" in ins.op_str and ins.mnemonic != "lea":
                    break
            if ok:
                txt = " ; ".join(f"{x.mnemonic} {x.op_str}".strip() for x in insns)
                out.append((addr, txt, bad_addr(addr)))
    print(f"\n===== {label}：找到 {len(out)} 个可用 gadget =====")
    clean = [x for x in out if not x[2]]
    print(f"  其中地址不含 0x0a 的有 {len(clean)} 个：")
    for addr, txt, _bad in clean[:12]:
        print(f"    0x{addr:08x} : {txt}")
    if not clean:
        print("   （没有地址干净的候选）")
    return clean


if __name__ == "__main__":
    print(f"目标: {BIN}")
    collect(b"\x31\xd2", "xor edx, edx")
    collect(b"\x99", "cdq")
    collect(b"\x5a", "pop edx")
