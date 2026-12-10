@echo off
chcp 65001 >nul
title Lab 2A - Stack Overflow and ROP (with narration)
cls
docker run --rm -it -v "C:\lab2a_src:/lab" -v "C:\lab2a_rec:/rec" -e DONE_FLAG=/rec/_done.flag lab2a:rec bash /rec/demo_paced.sh
ping -n 12 127.0.0.1 >nul
exit
