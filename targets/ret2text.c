/*
 * ret2text —— 第 1 题
 *
 * 场景：程序"自带"一段 call system("/bin/sh") 的代码（secure 函数），
 *       攻击者不需要写入任何自己的代码，只要把 vuln 的返回地址改成
 *       secure 里 system("/bin/sh") 的入口，控制流就会直接落到那里。
 *
 * 保护：NX 开启、无 Canary、无 PIE  ==> 代码段地址固定，可直接 ret 过去。
 * 漏洞：gets(s) 无长度限制。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -o ret2text ret2text.c
 *
 * 实现说明：溢出点放在 main 调用的 vuln() 里而不是直接放在 main 里。
 *   原因：Debian/Ubuntu 的 gcc 在 i386 上会给 main 额外插入"入口栈重对齐"序言
 *         lea ecx,[esp+4]; and esp,-16; push [ecx-4]; ... push ecx
 *   并在 epilogue 里用 `mov ecx,[ebp-4]; leave; lea esp,[ecx-4]` 把栈指针还原。
 *   若在 main 里溢出，[ebp-4] 存的 ecx 会被填充数据踩坏，程序在 ret 之前就崩，
 *   根本走不到我们劫持的返回地址。把缓冲区放进普通函数 vuln() 即可绕开。
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *__s);

/* 这段代码就是"现成的攻击载荷"，位于 .text，地址在编译期就固定了 */
void secure(void)
{
    system("/bin/sh");
}

void vuln(void)
{
    char s[100];

    gets(s);            /* <== 栈溢出点：无边界检查 */
    puts(s);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("There is a ready-made system(\"/bin/sh\") in .text, go find it!");
    vuln();

    return 0;
}
