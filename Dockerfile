# 实验 2A 专用 32 位 Linux 靶场环境
# 构建:  docker build -t lab2a:pwn "C:\Users\AN\Desktop\人工复核\lab2a"
# 使用:  docker run --rm -v "C:\Users\AN\Desktop\人工复核\lab2a:/lab" lab2a:pwn bash /lab/run_all.sh
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONUNBUFFERED=1

# 网络不稳，全部加重试；保持最小安装集
RUN set -eux; \
    dpkg --add-architecture i386; \
    apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=30 update; \
    ok=0; \
    for i in 1 2 3 4 5 6; do \
        if apt-get -o Acquire::Retries=10 -o Acquire::http::Timeout=45 install -y --no-install-recommends \
              build-essential \
              gcc-multilib \
              libc6-dev-i386 libc6-dbg:i386 libc6:i386 \
              binutils file procps \
              gdb \
              python3 python3-pip python3-dev \
              netcat-openbsd ca-certificates; \
        then ok=1; break; fi; \
        echo "apt retry $i"; rm -rf /var/lib/apt/lists/*; sleep 5; \
        apt-get -o Acquire::Retries=10 update; \
    done; \
    [ "$ok" = "1" ] || exit 1; \
    rm -rf /var/lib/apt/lists/*

# pwntools: 交互、ELF 解析、ROP gadget 搜索、libc 数据库
RUN set -eux; \
    for i in 1 2 3 4 5; do \
        if pip3 install --no-cache-dir --break-system-packages \
             -i https://pypi.tuna.tsinghua.edu.cn/simple \
             "pwntools==4.13.1"; \
        then break; fi; \
        echo "pip retry $i"; sleep 5; \
    done; \
    python3 -c "from pwn import ELF, context, ROP; print('pwntools import ok')"

WORKDIR /lab
CMD ["/bin/bash"]
