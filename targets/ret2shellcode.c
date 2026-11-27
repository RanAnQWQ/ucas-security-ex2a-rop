/*
 * ret2shellcode —— 第 2 题
 *
 * 场景：程序里没有任何 system()，也没有 /bin/sh；但存在一块"可写又可执行"
 *       的固定地址缓冲区 buf2，而且程序会把输入 strncpy 到那里。
 *       攻击者自己构造 shellcode，先"种"到该区域，再把返回地址指过去。
 *
 * 关于"可执行"这件事（重要）：
 *   课件里的原始环境运行在老内核上，.data/.bss 段本身就可执行，所以
 *   checksec 显示 NX 关闭。现代内核不再允许数据段默认执行 —— 用 readelf
 *   看 buf2 所在的 LOAD 段，FLAGS 只有 RW（不含 E），跳过去必然 SIGSEGV。
 *   而"关闭 NX"（-z execstack）只是把**栈**变成可执行，栈地址又被 ASLR
 *   随机化，无法在 payload 里写死。
 *   因此这里如实复现课件描述的那个前提："程序自己提供了一块 rwx 区域"——
 *   真实软件里 JIT、脚本引擎、解压器都会这么做（这正对应课件说的
 *   "这种完美的巧合在现实生活中几乎不存在"，但确实是这类题目的立足点）。
 *
 * 保护：NX 关闭（可执行栈）、无 Canary、无 PIE；buf2 所在页被程序显式置为 RWX。
 * 漏洞：gets(s) 溢出；strncpy 把 s 原样搬到 buf2。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -z execstack \
 *            -o ret2shellcode ret2shellcode.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

extern char *gets(char *__s);

/* 全局可写缓冲区：攻击者要把 shellcode 种在这里 */
char buf2[100];

static void prepare_exec_buffer(void)
{
    long page = (long)buf2 & ~0xfffL;
    if (mprotect((void *)page, 0x1000,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect");
        exit(1);
    }
}

void vuln(void)
{
    char s[100];

    gets(s);                       /* <== 栈溢出点 */
    strncpy(buf2, s, 100);         /* 输入被原样搬到全局区 */
    puts("[*] copied to buf2");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    prepare_exec_buffer();
    puts("No system(), no /bin/sh. Plant your own shellcode!");
    vuln();

    return 0;
}
