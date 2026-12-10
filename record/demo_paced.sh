#!/bin/bash
# 按 pace.tsv 给定的停顿执行 7 个 exploit，并把每章的真实时间戳记进 _timeline.tsv
# 停顿长度 = 对应解说语音的时长 + 余量，所以画面节奏天然跟解说同步。
G='\033[1;32m'; B='\033[1;34m'; C='\033[1;36m'; Y='\033[1;33m'; R='\033[0m'

R_DIR=/rec
PACE=$R_DIR/pace.tsv
TL=$R_DIR/_timeline.tsv
: > "$TL"

now_ms() { date +%s%3N; }
mark()   { printf '%s\t%s\t%s\n' "$1" "$2" "$(now_ms)" >> "$TL"; }

getpre() {
    local v
    # tr -d '\r'：防止文件带 CRLF，导致 sleep "18.98\r" 失败
    v=$(awk -F'\t' -v id="$1" '$1==id{print $2}' "$PACE" 2>/dev/null | tr -d '\r')
    echo "${v:-0}"
}
getpost() {
    local v
    v=$(awk -F'\t' -v id="$1" '$1==id{print $3}' "$PACE" 2>/dev/null | tr -d '\r')
    echo "${v:-0}"
}

clear
printf "\n"
printf "   ${C}《软件与系统安全》实验 2A${R}   ——   基于栈溢出的 ROP 利用\n\n"
printf "   ${Y}环境${R}  Debian 12 / glibc 2.36 / gcc 12.2 / pwntools 4.13.1\n"
printf "   ${Y}保护${R}  仅 NX（无 Canary、无 PIE），ASLR 全程开启\n"
printf "   ${Y}靶场${R}  7 个漏洞程序：ret2text … ret2dlresolve\n"
printf "\n"

# ---- 开场解说 ----
mark intro CHAPTER_START
sleep "$(getpre intro)"
mark intro CMD_DONE
sleep "$(getpost intro)"

# ---- 编译 ----
cd /lab/targets || exit 1
mark build CHAPTER_START
sleep "$(getpre build)"
printf "${G}root@lab2a${R}:${B}/lab/targets${R}# sh build.sh\n"
sh build.sh
mark build CMD_DONE
sleep "$(getpost build)"

# ---- 七道题 ----
cd /lab/exp || exit 1

run() {
    local id=$1; shift
    mark "$id" CHAPTER_START
    sleep "$(getpre "$id")"
    printf "\n${G}root@lab2a${R}:${B}/lab/exp${R}# %s\n" "$*"
    "$@"
    mark "$id" CMD_DONE
    sleep "$(getpost "$id")"
}

run t1 python3 exp_ret2text.py
run t2 python3 exp_ret2shellcode.py
run t3 python3 exp_ret2syscall.py
run t4 python3 exp_ret2libc1.py
run t5 python3 exp_ret2libc2.py
run t6 python3 exp_ret2libc3.py
run t7 python3 exp_ret2dlresolve.py

# ---- 收尾解说 ----
mark outro CHAPTER_START
printf "\n${Y}===========  7 / 7  全部拿到 shell  ===========${R}\n"
sleep "$(getpre outro)"
mark outro CMD_DONE

if [ -n "${DONE_FLAG:-}" ]; then
    : > "$DONE_FLAG"
fi
sleep 3
