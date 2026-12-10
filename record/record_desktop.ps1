# 录制 Windows 桌面：弹出最大化终端跑 demo，同时用 gdigrab 抓整个桌面
# 高分屏下物理分辨率是逻辑分辨率的 2 倍，故抓完统一缩放到 1600x1000
param(
    [string]$Bat  = "demo_win.bat",
    [string]$Out  = "",
    [int]$LingerSeconds = 6,
    [int]$MaxMinutes = 6
)

$ErrorActionPreference = "Stop"
$rec = "C:\Users\AN\Desktop\人工复核\lab2a\record"
if ([string]::IsNullOrEmpty($Out)) { $Out = Join-Path $rec "desktop_play.mp4" }
$batPath = Join-Path $rec $Bat
$done    = Join-Path $rec "_done.flag"
$ff      = "C:\Users\AN\AppData\Local\Microsoft\WinGet\Packages\Gyan.FFmpeg_Microsoft.Winget.Source_8wekyb3d8bbwe\ffmpeg-8.1.2-full_build\bin\ffmpeg.exe"

# ---- 0. 前置检查：Docker 必须在跑，否则录出来只有报错 ----
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
docker info *> $null
$dockerOk = ($LASTEXITCODE -eq 0)
$ErrorActionPreference = $prevEap
if (-not $dockerOk) { Write-Output "[!] Docker 未运行，先启动 Docker Desktop 再录制"; exit 1 }
Write-Output "[*] Docker 就绪"

Remove-Item $done -ErrorAction SilentlyContinue
Remove-Item $Out  -ErrorAction SilentlyContinue

# ---- 1. 起 ffmpeg（stdin 保留，可用 q 优雅收尾）----
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName  = $ff
$psi.Arguments = '-y -f gdigrab -draw_mouse 0 -framerate 15 -i desktop ' +
                 '-vf scale=1600:1000 -c:v libx264 -preset veryfast -crf 25 ' +
                 '-pix_fmt yuv420p "' + $Out + '"'
$psi.RedirectStandardInput = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow  = $true
$ffp = [System.Diagnostics.Process]::Start($psi)
Write-Output "[*] ffmpeg 已启动 (pid $($ffp.Id))"
Start-Sleep -Seconds 1

# ---- 2. 弹出最大化终端（用 cmd，本机默认终端是 Windows Terminal）----
Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "`"$batPath`"") -WindowStyle Maximized | Out-Null
Write-Output "[*] 已启动终端窗口"

# ---- 3. 等演示结束 ----
$deadline = (Get-Date).AddMinutes($MaxMinutes)
while (-not (Test-Path $done)) {
    if ($ffp.HasExited) { Write-Output "[!] ffmpeg 意外退出"; break }
    if ((Get-Date) -gt $deadline) { Write-Output "[!] 等待超时，强制收尾"; break }
    Start-Sleep -Milliseconds 400
}
Write-Output "[*] 演示结束，停留 $LingerSeconds 秒"
Start-Sleep -Seconds $LingerSeconds

# ---- 4. 优雅停止 ffmpeg ----
try { $ffp.StandardInput.WriteLine("q"); $ffp.StandardInput.Flush() } catch { }
if (-not $ffp.WaitForExit(20000)) {
    $ffp.Kill()
    Write-Output "[!] ffmpeg 未响应，已强制结束"
}

# ---- 5. 清理终端窗口 ----
Get-Process cmd -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID } | Stop-Process -Force -ErrorAction SilentlyContinue

if (Test-Path $Out) {
    $mb = [math]::Round((Get-Item $Out).Length / 1MB, 2)
    Write-Output "[+] 视频: $Out  ($mb MB)"
} else {
    Write-Output "[!] 没有生成视频"
}
