/*
 * ret2libc3 —— 第 6 题
 *
 * 场景：既没有 system()，也没有 "/bin/sh"。此时必须借助外部的 libc。
 *       但 libc 每次加载的基地址都被 ASLR 随机化了。
 *
 * 思路：两次劫持控制流
 *   第 1 次：溢出 -> puts(puts@got) 泄露 libc 中 puts 的真实地址，
 *            然后返回 main，程序重新进入可再次溢出的状态；
 *   第 2 次：libc_base = leaked - libc.sym["puts"]，
 *            算出 system 与 "/bin/sh" 的运行时地址 -> system("/bin/sh")。
 *
 * 保护：NX 开启、无 Canary、无 PIE、动态链接、ASLR 开启。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -o ret2libc3 ret2libc3.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *__s);

void secure(void)
{
    puts("[-] nothing useful in here");
}

/* 触发一次 puts 调用，保证 puts@plt / puts@got 存在 */
void leak_helper(void)
{
    puts("[*] leak_helper");
}

void vuln(void)
{
    char s[100];

    gets(s);            /* <== 栈溢出点 */
    puts(s);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    leak_helper();
    puts("No system(), no /bin/sh. You have to leak libc first.");
    vuln();

    return 0;
}
