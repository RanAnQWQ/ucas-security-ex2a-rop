/*
 * ret2syscall —— 第 3 题
 *
 * 场景：二进制里没有 system()，但 .data 段里有一段 "/bin/sh" 字符串；
 *       既然 NX 开着不能执行栈上代码，就"借用"代码段里现成的指令片段
 *       （gadgets）拼出一次 execve 系统调用。
 *
 * 保护：NX 开启、无 Canary、无 PIE；静态链接（代码段里 gadget 充足）。
 * 漏洞：gets(s) 溢出。
 *
 * 目标寄存器（x86 通过 int 0x80 进入内核）：
 *   eax = 0x0b   (__NR_execve)
 *   ebx = &"/bin/sh"
 *   ecx = 0
 *   edx = 0
 *
 * 编译：gcc -m32 -O0 -fno-stack-protector -fno-pie -no-pie -static \
 *            -o ret2syscall ret2syscall.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

extern char *gets(char *__s);

/* 数据段中的 /bin/sh，攻击者可以直接把它的地址塞进 ebx */
char sh[] = "/bin/sh";

void vuln(void)
{
    char s[100];

    gets(s);            /* <== 栈溢出点 */
    puts(sh);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    /* 注意：这里刻意不在提示语里写 "/bin/sh" 字面量。
     * 否则 elf.search(b"/bin/sh") 会先匹配到提示语里的子串，
     * 拿到的地址指向 "/bin/sh in .data..." 这串文字，
     * execve 就会去找一个叫这名字的文件，返回 ENOENT。 */
    puts("No system(). But .data holds a shell path and plenty of gadgets.");
    vuln();

    return 0;
}
