# -*- coding: utf-8 -*-
"""
实验 2A 演示视频的解说稿。

每一章有 pre / post 两段：
  pre  —— 在敲命令之前讲（介绍这一题的场景和思路）
  post —— 在看到输出之后讲（解释结果）
空的字符串表示这一章没有该段。

语速控制见 build_audio.py 的 NARR_RATE（默认 +0%，约 4~5 字/秒，正常讲解语速）。
"""

NARRATION = [
    dict(
        id="intro",
        pre="各位老师好，我是安然，学号 202618008829001。"
            "这是软件与系统安全实验二 A，基于栈溢出的 ROP 利用。"
            "实验环境是 Debian 十二，glibc 二点三六。"
            "七个靶场都只开启了 NX，没有 Canary，也没有 PIE，ASLR 全程开启。",
        post="",
    ),
    dict(
        id="build",
        pre="先编译七个靶场程序。统一使用三十二位、关闭栈保护、关闭 PIE 的编译选项，"
            "这样栈帧规整，偏移量也好算。编译完成后会打印每个程序的保护情况。",
        post="",
    ),
    dict(
        id="t1",
        pre="第一题 ret2text。程序里有一个从来没被调用过的 secure 函数，"
            "它内部就是 system 斜杠 bin 斜杠 sh。"
            "我们不需要写任何代码，只要把 vuln 的返回地址改成 secure 里 call system 之前的那条指令。",
        post="缓冲区到 ebp 是一百零八字节，加上保存的 ebp，一共一百一十二字节填充。"
             "返回地址被改成 0x0804918f，执行后拿到了 shell，id 显示是 root。",
    ),
    dict(
        id="t2",
        pre="第二题 ret2shellcode。这次既没有 system，也没有斜杠 bin 斜杠 sh 字符串。"
            "但 NX 是关的，而且程序会把输入原样拷贝到全局缓冲区 buf2。"
            "我们让那一页内存可读可写可执行，就可以自己写一段 shellcode 再跳过去。",
        post="shellcode 一共四十四字节，前面用 NOP 补齐到一百一十二字节，最后接上 buf2 的地址。"
             "执行后同样拿到了 shell。",
    ),
    dict(
        id="t3",
        pre="第三题 ret2syscall。二进制是静态链接的，里面没有 system，"
            "但数据段里留着斜杠 bin 斜杠 sh。"
            "我们只能用代码段里现成的指令片段，把 eax、ebx、ecx、edx 摆成 execve 系统调用需要的样子，"
            "再执行 int 0x80。",
        post="这一题有个坑：这个静态 glibc 里没有干净的 pop edx ret。"
             "最后是直接扫机器码，找到 pop edx、xor eax eax、pop edi、ret 这一条，才把链子拼起来。",
    ),
    dict(
        id="t4",
        pre="第四题 ret2libc1。这次 system 的 PLT 表项和斜杠 bin 斜杠 sh 字符串都在，要素齐全。"
            "我们只要伪造一个 cdecl 的栈帧：返回地址写 system 的 PLT，"
            "后面跟一个占位返回地址，再后面跟字符串的地址。",
        post="system 并不知道自己是被 call 进来的还是被 ret 进来的，"
             "它只会按约定去读 esp 加四的位置当参数，所以这样摆栈就直接生效。",
    ),
    dict(
        id="t5",
        pre="第五题 ret2libc2。这次字符串被删掉了。"
            "办法是先调用一次 gets，把它写进 bss 段的缓冲区，再把这个地址传给 system。"
            "难点是栈平衡：gets 是通过 ret 进入的，栈上会多出来一个 dword，必须插一条 pop ret 把它弹掉。",
        post="这条链一共一百三十六字节，先写入、再弹栈、再调用 system，成功拿到 shell。",
    ),
    dict(
        id="t6",
        pre="第六题 ret2libc3。system 和字符串都没有了，只能借助 libc。"
            "但 libc 的地址被 ASLR 随机化了，所以要先泄露："
            "用 puts 输出 puts 在 GOT 表里的真实地址，然后返回 main，重新来一次。",
        post="用泄露值减去 puts 在 libc 里的偏移，就得到 libc 基址，基址是页对齐的。"
             "再算出 system 和字符串的运行时地址，打第二次，成功。",
    ),
    dict(
        id="t7",
        pre="最后一题是我选的中高级挑战，ret2dlresolve。这道题连泄露都做不到。"
            "思路是在 bss 里伪造 ELF 的重定位项、符号表项和符号名字符串，"
            "让动态链接器自己去解析 system。三段偏移都从真实的段基址出发，指向我们伪造的数据。",
        post="可以看到 reloc_arg 是 0x4ad4，符号下标是一千二百一十六。"
             "解析器不做边界检查，所以这个越界下标在算术上看起来是合理的。"
             "最后 ld.so 把 system 的地址写回来并跳过去。",
    ),
    dict(
        id="outro",
        pre="七道题全部完成，都拿到了 root shell。"
            "所有源码、exploit 脚本和运行日志都开源在 GitHub 上，仓库地址写在报告里。谢谢老师。",
        post="",
    ),
]
