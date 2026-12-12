# ==========================================================
# USB 链路测速模块  (SSD 验货工作台 · 第 6 页签后端)
# 由原独立版 usb_speedtest.ps1 移植，保留全部原有能力：
#   直写(WriteThrough) / 正常写(带系统缓存) / 无缓冲读(robocopy /J)
#   + USB 父设备拓扑 + 自动判定 + CSV 历史记录 + finally 清理
# 新增（供工作台调用）：
#   -ResultJson <path>  输出结构化 JSON，服务端据此渲染界面
#   -HistoryPath <path> 指定历史 CSV 位置（默认本脚本同目录）
#   桥接芯片识别不再硬编码 VID_152D，查不到时自动回退通用 USB 存储设备
# 单独运行：powershell -ExecutionPolicy Bypass -File usb_speedtest.ps1 -Drive F:
# 注意：本文件必须保存为 UTF-8 with BOM，否则 PowerShell 5.1 中文会乱码
# ==========================================================
param(
    [string]$Drive = 'F:',
    [int]$SizeMB = 1024,
    [string]$ResultJson = '',
    [string]$HistoryPath = ''
)

$ErrorActionPreference = 'Continue'
if ([string]::IsNullOrEmpty($HistoryPath)) { $HistoryPath = Join-Path $PSScriptRoot 'usb_speedtest_history.csv' }
$tmpW   = Join-Path $Drive '_usbbench_w.tmp'
$tmpW2  = Join-Path $Drive '_usbbench_w2.tmp'
$tmpDir = Join-Path $env:TEMP 'usbbench_read_wb'
$buf = New-Object byte[] 1MB
(New-Object Random 20261202).NextBytes($buf)
$parent = '未识别'
$hubType = ''
$bridgeName = ''
$verdict = 'unknown'
$verdictText = ''

function Show-Rate($name, $sec) {
    $r = [math]::Round($SizeMB / $sec, 1)
    Write-Host ("  {0}: {1} MiB / {2} 秒 = {3} MB/s" -f $name, $SizeMB, [math]::Round($sec, 2), $r) -ForegroundColor Yellow
    return $r
}

try {
    foreach ($f in @($tmpW, $tmpW2, (Join-Path $tmpDir '_usbbench_w.tmp'))) {
        if (Test-Path -LiteralPath $f) { try { [System.IO.File]::Delete($f) } catch {} }
    }
    if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

    Write-Host "========== USB 链路测速 ==========" -ForegroundColor Cyan
    $letter = $Drive.TrimEnd(':')
    $vol = Get-Volume -DriveLetter $letter
    if (-not $vol) { throw "找不到盘符 $Drive 对应的卷" }
    Write-Host ("盘符: {0}  卷标: {1}  文件系统: {2}  可用: {3} GiB" -f $Drive, $vol.FileSystemLabel, $vol.FileSystem, [math]::Round($vol.SizeRemaining / 1GB, 2))
    Write-Host ("测试块: {0} MiB  |  时间: {1}" -f $SizeMB, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    Write-Host ""

    # 1) 直写: WriteThrough 绕过系统写缓存, 反映介质真实落盘下限
    Write-Host "[1/4] 直写测试 (WriteThrough)" -ForegroundColor Cyan
    $opts = [System.IO.FileOptions]::WriteThrough -bor [System.IO.FileOptions]::SequentialScan
    $fs = New-Object System.IO.FileStream($tmpW, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 1MB, $opts)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $SizeMB; $i++) { $fs.Write($buf, 0, $buf.Length) }
    $fs.Flush($true); $sw.Stop(); $fs.Dispose()
    $w1 = Show-Rate '直写' $sw.Elapsed.TotalSeconds

    # 2) 正常写: 带系统缓存, 更接近真实拷贝体验
    Write-Host "[2/4] 正常写测试 (带系统缓存)" -ForegroundColor Cyan
    $fs = New-Object System.IO.FileStream($tmpW2, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 1MB, [System.IO.FileOptions]::SequentialScan)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $SizeMB; $i++) { $fs.Write($buf, 0, $buf.Length) }
    $fs.Flush($true); $sw.Stop(); $fs.Dispose()
    $w2 = Show-Rate '正常写' $sw.Elapsed.TotalSeconds

    # 3) 无缓冲读: robocopy /J 绕过系统读缓存
    Write-Host "[3/4] 无缓冲读测试 (robocopy /J)" -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $null = robocopy $Drive $tmpDir '_usbbench_w.tmp' /J /R:1 /W:1 /NP /NJH /NJS 2>&1
    $rc = $LASTEXITCODE; $sw.Stop()
    # robocopy 0–7 才算成功；复制失败时耗时极短会算出虚高读速，必须中止而不是记入历史
    $copied = Join-Path $tmpDir '_usbbench_w.tmp'
    $copiedLen = if (Test-Path -LiteralPath $copied) { (Get-Item -LiteralPath $copied).Length } else { -1 }
    if ($rc -ge 8 -or $copiedLen -ne ($SizeMB * 1MB)) {
        throw ("无缓冲读失败：robocopy rc={0}，复制大小 {1} 字节（预期 {2}）" -f $rc, $copiedLen, ($SizeMB * 1MB))
    }
    $r1 = Show-Rate ('无缓冲读 [rc={0}]' -f $rc) $sw.Elapsed.TotalSeconds

    # 4) USB 拓扑：优先 JMS580 (VID_152D)，查不到则回退通用 USB 存储桥接
    Write-Host "[4/4] 当前 USB 链路拓扑" -ForegroundColor Cyan
    $bridges = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_152D' })
    if ($bridges.Count -eq 0) {
        $bridges = @(Get-PnpDevice -PresentOnly | Where-Object {
            ($_.Class -eq 'USB' -and $_.Service -eq 'USBSTOR') -or
            $_.FriendlyName -match 'UAS|JMicron|JMS|USB Attached SCSI|SATA Bridge'
        } | Select-Object -First 3)
    }
    foreach ($d in $bridges) {
        $p = $d | Get-PnpDeviceProperty -ErrorAction SilentlyContinue
        $pa = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_Parent').Data
        $loc = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_LocationPaths').Data
        $compat = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_CompatibleIds').Data
        if (-not [string]::IsNullOrEmpty($pa)) { $parent = [string]$pa }
        if (-not [string]::IsNullOrEmpty($compat)) { $hubType = [string]$compat }
        $bridgeName = [string]$d.FriendlyName
        Write-Host ("  桥接芯片: {0}" -f $d.FriendlyName)
        Write-Host ("  设备实例: {0}" -f $d.InstanceId)
        Write-Host ("  协议: {0}" -f $compat)
        Write-Host ("  父设备: {0}" -f $pa)
        Write-Host ("  链路路径: {0}" -f $loc)
        $hub = Get-PnpDevice | Where-Object { $_.InstanceId -eq $pa }
        if ($hub) {
            $hc = ($hub | Get-PnpDeviceProperty -ErrorAction SilentlyContinue | Where-Object KeyName -eq 'DEVPKEY_Device_CompatibleIds').Data
            if ([string]::IsNullOrEmpty($hc)) { $hc = '(无兼容ID)' }
            $hubType = [string]$hc
            Write-Host ("  父设备类型: {0} | {1}" -f $hub.FriendlyName, $hc)
        }
    }
    if ($bridges.Count -eq 0) { Write-Host "  未识别到 USB 存储桥接设备（不影响测速结果）" -ForegroundColor Gray }
    if ($parent -match 'ROOT_HUB30|ROOT_HUB20') {
        $is30 = $parent -match 'ROOT_HUB30'
        if ($is30) { Write-Host "  => 直连 USB 3.0 根集线器 (SuperSpeed 链路)" -ForegroundColor Green }
        else { Write-Host "  => 直连 USB 2.0 根集线器 (High-Speed 链路)" -ForegroundColor Red }
    } elseif ($hubType -match 'USB20_HUB') {
        Write-Host "  => 经过 USB 2.0 集线器, 速率被限制在 480 Mbps!" -ForegroundColor Red
    }

    # 判定
    Write-Host ""
    Write-Host "========== 判定 ==========" -ForegroundColor Cyan
    Write-Host "换线前基线: 直写 40.0 / 读 42.4 MB/s  (USB 2.0 链路)"
    Write-Host ("本次实测  : 直写 {0} / 正常写 {1} / 读 {2} MB/s" -f $w1, $w2, $r1)
    $gain = [math]::Round($r1 / 42.4, 1)
    Write-Host ("读速提升  : {0} 倍" -f $gain) -ForegroundColor Green
    if ($r1 -lt 60) {
        $verdict = 'usb2'
        $verdictText = 'USB 2.0 High-Speed (480 Mbps)：线材 / 接口 / Hub 仍是瓶颈。建议换 SuperSpeed 短线，直插主板后置 USB 3.x 口。'
        Write-Host ("  => {0}" -f $verdictText) -ForegroundColor Red
    } elseif ($r1 -lt 150) {
        $verdict = 'slow'
        $verdictText = '已是 USB 3.x 链路，但盘体较慢（机械盘）或运行在 BOT 模式。'
        Write-Host ("  => {0}" -f $verdictText) -ForegroundColor Yellow
    } else {
        $verdict = 'ok'
        $verdictText = 'SuperSpeed 链路正常，桥接 + UASP 已跑满 USB 3.0 5Gbps 实用上限。'
        Write-Host ("  => {0}" -f $verdictText) -ForegroundColor Green
    }
    if ($w1 -lt ($r1 / 2)) {
        Write-Host "  提示: 直写明显低于读速属正常现象 (exFAT + WriteThrough 保守值), 实际拷贝速度参考「正常写」" -ForegroundColor Gray
    }

    # CSV 历史记录（与独立版格式完全一致，可直接合并历史文件）
    $histDir = Split-Path -Parent $HistoryPath
    if ($histDir -and -not (Test-Path -LiteralPath $histDir)) { New-Item -ItemType Directory -Path $histDir -Force | Out-Null }
    if (-not (Test-Path -LiteralPath $HistoryPath)) {
        Add-Content -LiteralPath $HistoryPath -Value 'Time,Drive,SizeMiB,WriteThrough_MBs,NormalWrite_MBs,UnbufferedRead_MBs,Parent,HubType' -Encoding UTF8
    }
    Add-Content -LiteralPath $HistoryPath -Value ('{0},{1},{2},{3},{4},{5},"{6}","{7}"' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Drive, $SizeMB, $w1, $w2, $r1, $parent, $hubType) -Encoding UTF8
    Write-Host ("结果已追加到: {0}" -f $HistoryPath)

    # 结构化输出（工作台界面读取）
    if (-not [string]::IsNullOrEmpty($ResultJson)) {
        $out = [ordered]@{
            ok = $true
            time = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
            drive = $Drive
            sizeMiB = $SizeMB
            writeThrough = $w1
            normalWrite = $w2
            unbufferedRead = $r1
            readGain = $gain
            parent = $parent
            hubType = $hubType
            bridge = $bridgeName
            verdict = $verdict
            verdictText = $verdictText
            baselineRead = 42.4
            baselineWrite = 40.0
            label = $vol.FileSystemLabel
            fileSystem = $vol.FileSystem
            freeGiB = [math]::Round($vol.SizeRemaining / 1GB, 2)
            historyPath = $HistoryPath
            robocopyRC = $rc
        }
        $txt = $out | ConvertTo-Json -Compress
        $jd = Split-Path -Parent $ResultJson
        if ($jd -and -not (Test-Path -LiteralPath $jd)) { New-Item -ItemType Directory -Path $jd -Force | Out-Null }
        [System.IO.File]::WriteAllText($ResultJson, $txt, (New-Object System.Text.UTF8Encoding($false)))
    }
}
catch {
    if (-not [string]::IsNullOrEmpty($ResultJson)) {
        $errTxt = [ordered]@{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
        try { [System.IO.File]::WriteAllText($ResultJson, $errTxt, (New-Object System.Text.UTF8Encoding($false))) } catch {}
    }
    Write-Host ("测速失败: {0}" -f $_.Exception.Message) -ForegroundColor Red
}
finally {
    foreach ($f in @($tmpW, $tmpW2, (Join-Path $tmpDir '_usbbench_w.tmp'))) {
        if (Test-Path -LiteralPath $f) { try { [System.IO.File]::Delete($f) } catch {} }
    }
    if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    try { Write-Host ("临时文件已清理 | 可用空间: {0} GiB" -f [math]::Round((Get-Volume -DriveLetter $Drive.TrimEnd(':')).SizeRemaining / 1GB, 2)) } catch {}
}
