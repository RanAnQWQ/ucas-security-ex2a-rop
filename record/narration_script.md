# 实验 2A 演示视频 · 录音文稿

本稿对应 `play_final.mp4`（5 分 47 秒）。换成真人录音时按下面的时间点和时长念即可：
念完一段就停住，等画面切换到下一处提示再念下一段，节奏自然会对上。

## 时间轴总览

| 时间点 | 段落 | 时长 | 画面 |
| --- | --- | --- | --- |
| 00:04 | intro · 讲思路 | 24.1 秒 | 标题与实验环境信息 |
| 00:29 | build · 讲思路 | 14.5 秒 | 编译 7 个靶场，打印 checksec |
| 00:52 | t1 · 讲思路 | 18.4 秒 | 运行 exp_ret2text.py |
| 01:15 | t1 · 讲结果 | 15.7 秒 | 运行 exp_ret2text.py |
| 01:31 | t2 · 讲思路 | 21.8 秒 | 运行 exp_ret2shellcode.py |
| 01:58 | t2 · 讲结果 | 11.2 秒 | 运行 exp_ret2shellcode.py |
| 02:09 | t3 · 讲思路 | 22.0 秒 | 运行 exp_ret2syscall.py |
| 02:36 | t3 · 讲结果 | 14.5 秒 | 运行 exp_ret2syscall.py |
| 02:51 | t4 · 讲思路 | 20.5 秒 | 运行 exp_ret2libc1.py |
| 03:16 | t4 · 讲结果 | 12.4 秒 | 运行 exp_ret2libc1.py |
| 03:29 | t5 · 讲思路 | 22.2 秒 | 运行 exp_ret2libc2.py |
| 03:55 | t5 · 讲结果 | 7.6 秒 | 运行 exp_ret2libc2.py |
| 04:03 | t6 · 讲思路 | 18.8 秒 | 运行 exp_ret2libc3.py |
| 04:27 | t6 · 讲结果 | 12.8 秒 | 运行 exp_ret2libc3.py |
| 04:40 | t7 · 讲思路 | 23.3 秒 | 运行 exp_ret2dlresolve.py |
| 05:08 | t7 · 讲结果 | 18.8 秒 | 运行 exp_ret2dlresolve.py |
| 05:27 | outro · 讲思路 | 12.8 秒 | 7 / 7 汇总与仓库说明 |

纯语音合计约 5.0 分钟，加上命令执行时间，成片 5 分 47 秒。

## 逐段文稿

### 00:04　intro · 讲思路（24.1 秒）

画面：标题与实验环境信息

各位老师好，我是安然，学号 202628015059001。这是软件与系统安全实验二 A，基于栈溢出的 ROP 利用。实验环境是 Debian 十二，glibc 二点三六。七个靶场都只开启了 NX，没有 Canary，也没有 PIE，ASLR 全程开启。

### 00:29　build · 讲思路（14.5 秒）

画面：编译 7 个靶场，打印 checksec

先编译七个靶场程序。统一使用三十二位、关闭栈保护、关闭 PIE 的编译选项，这样栈帧规整，偏移量也好算。编译完成后会打印每个程序的保护情况。

### 00:52　t1 · 讲思路（18.4 秒）

画面：运行 exp_ret2text.py

第一题 ret2text。程序里有一个从来没被调用过的 secure 函数，它内部就是 system 斜杠 bin 斜杠 sh。我们不需要写任何代码，只要把 vuln 的返回地址改成 secure 里 call system 之前的那条指令。

### 01:15　t1 · 讲结果（15.7 秒）

画面：运行 exp_ret2text.py

缓冲区到 ebp 是一百零八字节，加上保存的 ebp，一共一百一十二字节填充。返回地址被改成 0x0804918f，执行后拿到了 shell，id 显示是 root。

### 01:31　t2 · 讲思路（21.8 秒）

画面：运行 exp_ret2shellcode.py

第二题 ret2shellcode。这次既没有 system，也没有斜杠 bin 斜杠 sh 字符串。但 NX 是关的，而且程序会把输入原样拷贝到全局缓冲区 buf2。我们让那一页内存可读可写可执行，就可以自己写一段 shellcode 再跳过去。

### 01:58　t2 · 讲结果（11.2 秒）

画面：运行 exp_ret2shellcode.py

shellcode 一共四十四字节，前面用 NOP 补齐到一百一十二字节，最后接上 buf2 的地址。执行后同样拿到了 shell。

### 02:09　t3 · 讲思路（22.0 秒）

画面：运行 exp_ret2syscall.py

第三题 ret2syscall。二进制是静态链接的，里面没有 system，但数据段里留着斜杠 bin 斜杠 sh。我们只能用代码段里现成的指令片段，把 eax、ebx、ecx、edx 摆成 execve 系统调用需要的样子，再执行 int 0x80。

### 02:36　t3 · 讲结果（14.5 秒）

画面：运行 exp_ret2syscall.py

这一题有个坑：这个静态 glibc 里没有干净的 pop edx ret。最后是直接扫机器码，找到 pop edx、xor eax eax、pop edi、ret 这一条，才把链子拼起来。

### 02:51　t4 · 讲思路（20.5 秒）

画面：运行 exp_ret2libc1.py

第四题 ret2libc1。这次 system 的 PLT 表项和斜杠 bin 斜杠 sh 字符串都在，要素齐全。我们只要伪造一个 cdecl 的栈帧：返回地址写 system 的 PLT，后面跟一个占位返回地址，再后面跟字符串的地址。

### 03:16　t4 · 讲结果（12.4 秒）

画面：运行 exp_ret2libc1.py

system 并不知道自己是被 call 进来的还是被 ret 进来的，它只会按约定去读 esp 加四的位置当参数，所以这样摆栈就直接生效。

### 03:29　t5 · 讲思路（22.2 秒）

画面：运行 exp_ret2libc2.py

第五题 ret2libc2。这次字符串被删掉了。办法是先调用一次 gets，把它写进 bss 段的缓冲区，再把这个地址传给 system。难点是栈平衡：gets 是通过 ret 进入的，栈上会多出来一个 dword，必须插一条 pop ret 把它弹掉。

### 03:55　t5 · 讲结果（7.6 秒）

画面：运行 exp_ret2libc2.py

这条链一共一百三十六字节，先写入、再弹栈、再调用 system，成功拿到 shell。

### 04:03　t6 · 讲思路（18.8 秒）

画面：运行 exp_ret2libc3.py

第六题 ret2libc3。system 和字符串都没有了，只能借助 libc。但 libc 的地址被 ASLR 随机化了，所以要先泄露：用 puts 输出 puts 在 GOT 表里的真实地址，然后返回 main，重新来一次。

### 04:27　t6 · 讲结果（12.8 秒）

画面：运行 exp_ret2libc3.py

用泄露值减去 puts 在 libc 里的偏移，就得到 libc 基址，基址是页对齐的。再算出 system 和字符串的运行时地址，打第二次，成功。

### 04:40　t7 · 讲思路（23.3 秒）

画面：运行 exp_ret2dlresolve.py

最后一题是我选的中高级挑战，ret2dlresolve。这道题连泄露都做不到。思路是在 bss 里伪造 ELF 的重定位项、符号表项和符号名字符串，让动态链接器自己去解析 system。三段偏移都从真实的段基址出发，指向我们伪造的数据。

### 05:08　t7 · 讲结果（18.8 秒）

画面：运行 exp_ret2dlresolve.py

可以看到 reloc_arg 是 0x4ad4，符号下标是一千二百一十六。解析器不做边界检查，所以这个越界下标在算术上看起来是合理的。最后 ld.so 把 system 的地址写回来并跳过去。

### 05:27　outro · 讲思路（12.8 秒）

画面：7 / 7 汇总与仓库说明

七道题全部完成，都拿到了 root shell。所有源码、exploit 脚本和运行日志都开源在 GitHub 上，仓库地址写在报告里。谢谢老师。
