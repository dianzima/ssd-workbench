# =============================================================================
# SSD 验货工作台 · 打包脚本
#   输入：源码 app\（server.js / features.js / qrcode.js / index.html / usb_speedtest.ps1）
#        第三方工具从已安装目录取（CrystalDiskInfo / CrystalDiskMark / node.exe）
#   输出：dist\SSD验货工作台.exe + 使用说明.html + 文件校验.txt + LICENSE.txt
#   流程：语法检查 -> 单元测试 -> 组包(7z) -> IExpress 生成单文件 exe -> 记录 SHA256
# =============================================================================
param(
  [string]$Source = $PSScriptRoot,
  # 工具目录：优先取 ProgramData 里的正式安装（新版安装位置），否则退回旧的 LOCALAPPDATA
  [string]$Tools  = $(if (Test-Path "$env:ProgramData\SSD-Workbench\app\runtime\node.exe") { "$env:ProgramData\SSD-Workbench\app" } else { "$env:LOCALAPPDATA\SSD-Workbench\app" }),
  [string]$OutDir = (Join-Path $PSScriptRoot 'dist')
)
$ErrorActionPreference = 'Stop'
$stage = Join-Path $env:TEMP 'ssdwb-build'
$out   = Join-Path $stage 'out\SSD-Workbench-setup.exe'

function Fail($m) { Write-Host "[FAIL] $m" -ForegroundColor Red; exit 1 }
function Step($m) { Write-Host "[..] $m" -ForegroundColor Cyan }

if (-not (Test-Path (Join-Path $Source 'app\server.js'))) { Fail "源码目录不对：$Source" }
if (-not (Test-Path (Join-Path $Tools 'runtime\node.exe'))) { Fail "找不到运行时：$Tools\runtime\node.exe" }
$node = Join-Path $Tools 'runtime\node.exe'
$sevenZip = 'C:\Program Files\7-Zip\7z.exe'
if (-not (Test-Path $sevenZip)) { Fail '需要 7-Zip：C:\Program Files\7-Zip\7z.exe' }

# ---------- 1. 语法检查 ----------
Step '语法检查'
foreach ($f in 'server.js', 'features.js', 'qrcode.js') {
  & $node --check (Join-Path $Source "app\$f")
  if ($LASTEXITCODE -ne 0) { Fail "$f 语法错误" }
}
$ps1 = Join-Path $Source 'app\usb_speedtest.ps1'
if (-not (Test-Path $ps1)) { Fail '缺少 app\usb_speedtest.ps1' }
$bom = [IO.File]::ReadAllBytes($ps1)[0..2]
if ($bom[0] -ne 0xEF -or $bom[1] -ne 0xBB -or $bom[2] -ne 0xBF) { Fail 'usb_speedtest.ps1 必须保存为 UTF-8 with BOM（PowerShell 5.1 中文依赖）' }
try { [void][scriptblock]::Create((Get-Content $ps1 -Raw -Encoding UTF8)) }
catch { Fail ('usb_speedtest.ps1 语法错误：' + $_.Exception.Message) }

# ---------- 2. 单元测试 ----------
Step '运行单元测试'
Push-Location $Source
& $node --test (Join-Path $Source 'tests\judge.test.js') | Out-Host
$testExit = $LASTEXITCODE
Pop-Location
if ($testExit -ne 0) { Fail '单元测试未通过' }

# ---------- 3. 组 stage ----------
Step "组包 -> $stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $stage 'app\runtime'), (Join-Path $stage 'out') -Force | Out-Null

Copy-Item (Join-Path $Source 'app\server.js'), (Join-Path $Source 'app\features.js'),
  (Join-Path $Source 'app\qrcode.js'), (Join-Path $Source 'app\index.html'),
  (Join-Path $Source 'app\usb_speedtest.ps1') -Destination (Join-Path $stage 'app')
Copy-Item (Join-Path $Tools 'runtime\node.exe') -Destination (Join-Path $stage 'app\runtime')
foreach ($t in 'CrystalDiskInfo', 'CrystalDiskMark') {
  Copy-Item (Join-Path $Tools $t) -Destination (Join-Path $stage 'app') -Recurse
}
Copy-Item (Join-Path $Source 'boot\boot.ps1'), (Join-Path $Source 'boot\7za.exe'),
  (Join-Path $Source 'LICENSE') -Destination $stage

# 清掉开发者本机的痕迹：SMART 历史、CDI 配置里的盘序列号、旧报告
Remove-Item (Join-Path $stage 'app\CrystalDiskInfo\Smart') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $stage 'app\CrystalDiskInfo\DiskInfo.ini') -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $stage 'app\CrystalDiskInfo\DiskInfo.txt') -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path (Join-Path $stage 'app\reports') -Force | Out-Null

# ---------- 4. 版本指纹 + 完整性清单 ----------
$codeFiles = 'server.js', 'features.js', 'qrcode.js', 'index.html', 'usb_speedtest.ps1'
$joined = ''
foreach ($f in $codeFiles) {
  $joined += (Get-FileHash (Join-Path $stage "app\$f") -Algorithm SHA256).Hash
}
$ms = [IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($joined))
$version = (Get-FileHash -InputStream $ms -Algorithm SHA256).Hash.Substring(0, 12).ToLower()
$version | Set-Content (Join-Path $stage 'version.txt') -Encoding ASCII
Write-Host "     版本指纹 $version"

$lines = foreach ($f in $codeFiles) {
  $h = (Get-FileHash (Join-Path $stage "app\$f") -Algorithm SHA256).Hash.ToLower()
  "$h  $f"
}
$lines | Set-Content (Join-Path $stage 'integrity.txt') -Encoding UTF8
Write-Host "     完整性清单 $($lines.Count) 个文件"

# 安装脚本里的版本号在构建时注入；cmd 只认 CRLF 行尾，LF 会让它把整段当成一条命令直接报错，
# 而 IExpress 隐藏了控制台，表现就是「双击没反应」。这里统一规范成 CRLF，再按 GBK 落盘
# （cmd 用系统 OEM 代码页解析中文，简体中文为 936）。
$setupTpl = [IO.File]::ReadAllText((Join-Path $Source 'boot\setup.cmd'), [Text.Encoding]::UTF8)
$setupTpl = $setupTpl.Replace('{{VERSION}}', $version) -replace "`r?`n", "`r`n"
[IO.File]::WriteAllText((Join-Path $stage 'setup.cmd'), $setupTpl, [Text.Encoding]::GetEncoding(936))

# 启动器同样规范行尾（PowerShell 容错，但保持一致，避免以后被别的工具读坏）
$boot = [IO.File]::ReadAllText((Join-Path $Source 'boot\boot.ps1'), [Text.Encoding]::UTF8)
[IO.File]::WriteAllText((Join-Path $stage 'boot.ps1'), ($boot -replace "`r?`n", "`r`n"), (New-Object Text.UTF8Encoding($true)))

# ---------- 5. pkg.7z ----------
Step '压缩载荷 pkg.7z'
Push-Location $stage
& $sevenZip a -t7z -mx=7 -bso0 -bsp0 (Join-Path $stage 'pkg.7z') 'app' 'version.txt' 'integrity.txt' 'boot.ps1' 'LICENSE' | Out-Null
$zipExit = $LASTEXITCODE
Pop-Location
if ($zipExit -ne 0) { Fail '7z 压缩失败' }

# ---------- 6. IExpress ----------
Step '生成单文件 exe（IExpress）'
$sed = @"
[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=1
HideExtractAnimation=0
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=
DisplayLicense=
FinishMessage=
TargetName=$out
FriendlyName=SSD Workbench
AppLaunched=setup.cmd
PostInstallCmd=<None>
AdminQuietInstCmd=
UserQuietInstCmd=
SourceFiles=SourceFiles
[SourceFiles]
SourceFiles0=$stage\
[SourceFiles0]
%FILE0%=
%FILE1%=
%FILE2%=
[Strings]
FILE0=setup.cmd
FILE1=7za.exe
FILE2=pkg.7z
"@
$sedPath = Join-Path $stage 'build.sed'
[IO.File]::WriteAllText($sedPath, $sed, [Text.Encoding]::Default)
if (Test-Path $out) { Remove-Item $out -Force }
& "$env:WINDIR\System32\iexpress.exe" /N /Q $sedPath | Out-Null
for ($i = 0; $i -lt 120 -and -not (Test-Path $out); $i++) { Start-Sleep -Milliseconds 500 }
if (-not (Test-Path $out)) { Fail 'IExpress 未生成 exe（看 %TEMP% 下的 build.sed 与 iexpress 日志）' }

# ---------- 7. 发布 ----------
Step "输出到 $OutDir"
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$target = Join-Path $OutDir 'SSD验货工作台.exe'
Copy-Item $out $target -Force
$hash = (Get-FileHash $target -Algorithm SHA256).Hash
$size = (Get-Item $target).Length
$date = Get-Date -Format 'yyyy-MM-dd'

# 说明文档里的占位符一并替换，避免文档写着上一版的指纹
$html = Get-Content (Join-Path $Source 'docs\使用说明.html') -Raw -Encoding UTF8
$html = $html.Replace('{{VERSION}}', $version).Replace('{{DATE}}', $date)
$html | Set-Content (Join-Path $OutDir '使用说明.html') -Encoding UTF8

Write-Host ("     " + $target)
Write-Host ("     {0:N0} 字节 / SHA256 {1}" -f $size, $hash)
Write-Host "     版本指纹 $version"

# 文件校验.txt
$tpl = Get-Content (Join-Path $Source 'docs\文件校验.txt') -Raw -Encoding UTF8
$tpl = $tpl.Replace('{{SIZE}}', "$size").Replace('{{SHA256}}', $hash).Replace('{{VERSION}}', $version).
  Replace('{{DATE}}', $date)
$tpl | Set-Content (Join-Path $OutDir '文件校验.txt') -Encoding UTF8
Copy-Item (Join-Path $Source 'LICENSE') (Join-Path $OutDir 'LICENSE.txt') -Force

Write-Host '[DONE] 打包完成' -ForegroundColor Green
