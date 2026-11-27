/*
 * ret2libc2 —— 第 5 题
 *
 * 场景：system() 还在，但整个二进制里已经没有 "/bin/sh" 了。
 *       于是先"手动 call" 一次 gets，把 "/bin/sh" 写进可写的 .bss，
 *       再把它作为 system 的参数传进去。
 *
 * 要点：gets 是通过 ret 进入的（不是 call），因此它眼里的栈布局是
 *       [返回地址][参数1]，需要精心安排；gets 返回后还要把它留在栈上的
 *       "参数"弹掉，才能让 system 拿到正确的 [esp+4]，故需要一条
 *       pop xxx; ret 或 add esp,4; ret 来保持栈平衡。
 *
 * 保护：NX 开启、无 Canary、无 PIE、动态链接。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -o ret2libc2 ret2libc2.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *__s);

/* 可写的 .bss 缓冲区，用来存放我们自己写进去的 "/bin/sh" */
char buf2[100];

void secure(void)
{
    system("echo '[-] no /bin/sh in this binary'");
}

/* 一个平平无奇的辅助函数：为编译器提供规整的 epilogue，也让 .text 里
 * 出现可用的 `pop r; ret` 片段 */
void init_menu(void)
{
    puts("[*] menu initialized");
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
    init_menu();
    puts("system() exists but /bin/sh is gone. Write it yourself.");
    vuln();

    return 0;
}
