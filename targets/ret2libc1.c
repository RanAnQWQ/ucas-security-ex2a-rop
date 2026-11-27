/*
 * ret2libc1 —— 第 4 题
 *
 * 场景：程序里有 system()（通过 secure 调用过），.rodata 里还留着
 *       "/bin/sh" 字符串。要素齐全：只需要把 vuln 的返回地址改成
 *       system@plt，并伪造好 cdecl 的栈布局，让 [esp+4] 恰好是 /bin/sh。
 *
 * 保护：NX 开启、无 Canary、无 PIE、动态链接。
 * 漏洞：gets(s) 溢出。
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -o ret2libc1 ret2libc1.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *__s);

/* /bin/sh 留在 .rodata（只读数据段），地址固定 */
char binsh[] = "/bin/sh";

/* 程序自己的 system 调用，参数不是 /bin/sh —— 所以不能直接 ret 到这个函数开头 */
void secure(void)
{
    system("echo '[-] secure() only prints this'");
}

void vuln(void)
{
    char s[100];

    gets(s);            /* <== 栈溢出点 */
    puts(binsh);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("system() exists and .rodata holds the shell path. Wire them together.");
    vuln();

    return 0;
}
