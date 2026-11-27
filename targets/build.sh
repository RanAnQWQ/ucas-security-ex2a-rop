#!/bin/sh
# 一键构建 6 道课堂 ROP 靶场 + 1 道中高级挑战题
# 用法: sh build.sh
set -eu
cd "$(dirname "$0")"

CC=${CC:-gcc}
WARN="-Wno-deprecated-declarations -Wno-builtin-declaration-mismatch"
# 统一基线：32 位、关闭栈保护、关闭 PIE、无优化（保证栈帧规整，便于讲解偏移）
BASE="-m32 -O0 -fno-stack-protector -fno-pie -no-pie $WARN"

build() {
    name=$1; shift
    printf '[*] building %-14s' "$name"
    $CC $BASE "$@" -o "$name" "$name.c"
    echo "ok"
}

# 1) ret2text : 仅 NX
build ret2text
# 2) ret2shellcode : NX 关闭（可执行栈）
build ret2shellcode -z execstack -Wl,-z,execstack
# 3) ret2syscall : NX + 静态链接（代码段 gadget 充足）
build ret2syscall -static
# 4) ret2libc1 : NX + 动态链接
build ret2libc1
# 5) ret2libc2 : NX + 动态链接
build ret2libc2
# 6) ret2libc3 : NX + 动态链接
build ret2libc3
# 7) ret2dlresolve : NX + 动态链接 + Partial RELRO
build ret2dlresolve

echo
echo "[*] done. protections:"
for f in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
    printf '%-16s ' "$f"
    python3 - "$f" <<'PY'
import sys
from pwn import ELF, context
context.log_level = 'error'
e = ELF(sys.argv[1], checksec=False)
c = e.checksec()
print(c if isinstance(c, str) else ' '.join(f'{k}={v}' for k, v in c))
PY
done
