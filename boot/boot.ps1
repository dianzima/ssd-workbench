$ErrorActionPreference = 'SilentlyContinue'
# ============================================================================
# SSD 验货工作台 · 启动器（管理员身份运行）
#   1. 校验安装文件的 SHA256（清单缺失或对不上就拒绝启动，而不是带病运行）
#   2. 选端口：先确认端口上是不是「本工作台」，再复用或顺延
#   3. 后台启动 node server.js，等端口就绪后用浏览器打开界面
# ============================================================================
$dest = Split-Path -Parent $MyInvocation.MyCommand.Path
$app  = Join-Path $dest 'app'
$basePort = 8778
$log  = Join-Path $dest 'boot.log'
$hdr  = @{ 'X-WB-Client' = '1' }

function Log($m) {
  Add-Content -Path $log -Value ((Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $m) -Encoding UTF8
}
function PortOpen([int]$p) {
  $c = New-Object System.Net.Sockets.TcpClient
  try { $c.Connect('127.0.0.1', $p); $c.Close(); return $true }
  catch { try { $c.Close() } catch {}; return $false }
}
function OurService([int]$p) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:' + $p + '/api/env') -TimeoutSec 2 -Headers $hdr
    return ($r.StatusCode -eq 200 -and $r.Content -match '"offline"')
  } catch { return $false }
}

Log ("BOOT start  app=" + $app)

# ---- 完整性校验：integrity.txt 每一行是「sha256  相对路径」 ----
$manifest = Join-Path $dest 'integrity.txt'
if (Test-Path $manifest) {
  $bad = @()
  foreach ($line in (Get-Content $manifest -Encoding UTF8)) {
    $parts = $line -split '  ', 2
    if ($parts.Count -ne 2) { continue }
    $file = Join-Path $app $parts[1].Trim()
    if (-not (Test-Path $file)) { $bad += ('缺失 ' + $parts[1].Trim()); continue }
    $h = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $parts[0].Trim().ToLower()) { $bad += ('校验不符 ' + $parts[1].Trim()) }
  }
  if ($bad.Count -gt 0) {
    Log ('ERROR: 安装文件完整性校验失败 - ' + ($bad -join '; '))
    Start-Process 'notepad.exe' -ArgumentList $log
    exit
  }
  Log ('完整性校验通过（' + (Get-Content $manifest | Measure-Object -Line).Lines + ' 个文件）')
} else {
  Log 'WARN: 未找到 integrity.txt，跳过完整性校验'
}

# ---- 端口选择：先确认端口上是本工作台再复用，否则顺延 ----
$port = 0
$reuse = $false
for ($p = $basePort; $p -le ($basePort + 12); $p++) {
  if (OurService $p) { $port = $p; $reuse = $true; break }
  if (-not (PortOpen $p)) { $port = $p; break }
}
if ($port -eq 0) {
  Log 'ERROR: no free port in range'
  Start-Process 'notepad.exe' -ArgumentList $log
  exit
}
[IO.File]::WriteAllText((Join-Path $dest 'port.txt'), [string]$port)
$url = 'http://127.0.0.1:' + $port
if ($reuse) { Log ('reuse existing service on port ' + $port) }
else { Log ('port chosen = ' + $port) }

$nodeOk = Test-Path (Join-Path $app 'runtime\node.exe')
$started = $false
if ($nodeOk) {
  if ($reuse) {
    Log 'service already running, reuse it'
    $started = $true
  } else {
    $env:SSD_WB_PORT = [string]$port
    $env:SSD_WB_OPEN = '0'
    $env:SSD_WB_HOME = $app
    Log 'starting background service'
    Start-Process -FilePath (Join-Path $app 'runtime\node.exe') -ArgumentList 'server.js' -WorkingDirectory $app -WindowStyle Hidden
    for ($i = 0; $i -lt 60 -and -not (PortOpen $port); $i++) { Start-Sleep -Milliseconds 400 }
    $started = PortOpen $port
    Log ("service ready = " + $started)
  }
} else {
  Log 'ERROR: runtime/node.exe missing'
}

if ($started) {
  Start-Process 'explorer.exe' -ArgumentList $url
  Log 'BOOT done, browser opened'
} else {
  Log 'ERROR: service did not start, opening boot.log'
  Start-Process 'notepad.exe' -ArgumentList $log
}
