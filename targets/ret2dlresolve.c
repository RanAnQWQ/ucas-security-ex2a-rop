/*
 * ret2dlresolve —— 中高级挑战题（选自 CTF-wiki medium-rop: ret2dlresolve）
 *
 * 场景：比 ret2libc3 更苛刻 —— 连泄露 libc 的调用都凑不齐（没有 puts@plt
 *       可用、或者根本不想泄露），直接"伪造"一个动态链接器需要的
 *       Elf32_Rel / Elf32_Sym / 符号名字符串，让 ld.so 自己把 system
 *       解析出来并跳到它。
 *
 * 利用链：
 *   read(0, bss, len)  ->  把伪造的 dlresolve 数据结构写进 .bss
 *   plt0 (push link_map; jmp _dl_runtime_resolve)
 *   接上 index = (fake_reloc_addr - reloc_arg_base) / 8
 *   ld.so 解析出 system -> 以 "/bin/sh" 为参数调用
 *
 * 保护：NX 开启、无 Canary、无 PIE、动态链接、Partial RELRO。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -o ret2dlresolve ret2dlresolve.c
 */
#include <stdio.h>
#include <unistd.h>

void vuln(void)
{
    char s[100];

    write(1, "[*] give me your payload: ", 26);
    read(0, s, 0x200);      /* <== 栈溢出点（read 本身二进制安全） */
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    write(1, "[*] bye\n", 8);

    return 0;
}
