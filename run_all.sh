#!/bin/bash
# 在容器内一次性完成：环境记录 -> 编译 -> 保护/段权限取证 -> 7 道题利用 -> 日志归档
# 用法（宿主机）:
#   docker run --rm -v "<workspace>/lab2a:/lab" lab2a:pwn bash /lab/run_all.sh
set -u
cd /lab
mkdir -p results
L=/lab/results

run() {   # run <日志名> <命令...>
    local name="$1"; shift
    echo "### $name : $*" >> "$L/$name"
    "$@" >> "$L/$name" 2>&1
    echo "[exit=$?] $name" >> "$L/$name"
}

# ---------------------------------------------------------------- 0. 环境
{
  echo "===== 0. 实验环境 ====="
  cat /etc/os-release | head -4
  echo
  uname -a
  echo
  gcc --version | head -1
  echo
  python3 -c "from pwn import ELF, context, ROP; print('pwntools: import ok')"
  python3 -c "import capstone; print('capstone', capstone.__version__)"
  echo
  echo "内核 ASLR: $(cat /proc/sys/kernel/randomize_va_space)  (2 = 完全随机化)"
} > "$L/00_env.log" 2>&1

# ---------------------------------------------------------------- 1. 编译
cd /lab/targets
sh build.sh > "$L/01_build.log" 2>&1
echo "[exit=$?] build.sh" >> "$L/01_build.log"

# ---------------------------------------------------------------- 2. 取证
{
  echo "----- 关键函数的反汇编（报告里的证据） -----"
  for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
      echo
      echo "================ $f ================"
      echo "--- vuln ---"
      objdump -d -M intel --disassemble=vuln "$f" 2>/dev/null | sed -n '/<vuln>/,$p'
      echo "--- secure ---"
      objdump -d -M intel --disassemble=secure "$f" 2>/dev/null | sed -n '/<secure>/,$p'
  done
} > "$L/04_disasm.log" 2>&1

{
  echo "----- readelf 段权限（关注 FLAGS 中的 E 位） -----"
  for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
      echo
      echo "=== $f ==="
      readelf -W -l "$f" | grep -E "LOAD|GNU_STACK|GNU_RELRO"
      echo "--- file ---"
      file "$f"
  done
} > "$L/02_segments.log" 2>&1

{
  python3 - <<'PY'
from pwn import ELF, context
context.log_level = 'error'
for f in ["ret2text","ret2shellcode","ret2syscall","ret2libc1","ret2libc2","ret2libc3","ret2dlresolve"]:
    e = ELF(f, checksec=False)
    print(f"\n=== {f} ===")
    cs = e.checksec()
    print(cs if isinstance(cs, str) else " ".join(f"{k}={v}" for k,v in cs))
    if f == "ret2shellcode":
        buf2 = e.symbols["buf2"]
        print(f"  buf2 = {hex(buf2)}")
        for seg in e.segments:
            h = seg.header
            if h.p_type == "PT_LOAD":
                lo, hi = h.p_vaddr, h.p_vaddr + h.p_memsz
                hit = "  <== buf2 在这个段里" if lo <= buf2 < hi else ""
                print(f"  LOAD {hex(lo)}-{hex(hi)} flags={h.p_flags}{hit}")
PY
} > "$L/03_checksec.log" 2>&1

# ---------------------------------------------------------------- 3. 逐题
cd /lab/exp
for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
    timeout 60 python3 "exp_$t.py" > "$L/exp_$t.log" 2>&1
    echo "[exit=$?] exp_$t" >> "$L/exp_$t.log"
done

# ---------------------------------------------------------------- 4. 汇总
{
  echo "===== 各题结果速览 ====="
  for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
      st=$(grep -o '\[exit=[0-9]*\] exp_.*' "$L/exp_$t.log" | head -1)
      pwned=$(grep -c 'PWNED' "$L/exp_$t.log")
      echo "$t : $st , PWNED出现 $pwned 次"
  done
} > "$L/99_summary.log" 2>&1

echo "ALL DONE"
