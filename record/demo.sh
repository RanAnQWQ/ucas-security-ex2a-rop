#!/bin/bash
# 在 xterm 里依次执行 7 个 exploit（录制的是这个终端窗口的真实屏幕）
G='\033[1;32m'; B='\033[1;34m'; C='\033[1;36m'; Y='\033[1;33m'; R='\033[0m'

clear
printf "\n"
printf "   ${C}《软件与系统安全》实验 2A${R}   ——   基于栈溢出的 ROP 利用\n"
printf "\n"
printf "   ${Y}环境${R}  Debian 12 / glibc 2.36 / gcc 12.2 / pwntools 4.13.1\n"
printf "   ${Y}保护${R}  仅 NX（无 Canary、无 PIE），ASLR 全程开启\n"
printf "   ${Y}靶场${R}  7 个漏洞程序：ret2text … ret2dlresolve\n"
printf "\n"
sleep 4

cd /lab/targets || exit 1
printf "${G}root@lab2a${R}:${B}/lab/targets${R}# sh build.sh\n"
sleep 1.5
sh build.sh
sleep 3

for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2dlresolve; do
    cd /lab/exp || exit 1
    printf "\n${G}root@lab2a${R}:${B}/lab/exp${R}# python3 exp_${t}.py\n"
    sleep 1.5
    python3 "exp_${t}.py"
    sleep 2.5
done

printf "\n"
printf "${Y}===========  7 / 7  全部拿到 shell  ===========${R}\n"
sleep 5
