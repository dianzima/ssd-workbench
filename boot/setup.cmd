@echo off
rem ============================================================================
rem SSD 验货工作台 · 安装/升级脚本（由 exe 解压后运行，构建时替换 {{VERSION}}）
rem 安装位置在 %ProgramData%，并收紧 ACL：只有 Administrators / SYSTEM 可写，
rem 其他用户只能读+执行。这样中等完整性进程无法替换 server.js / node.exe，
rem 也就不存在「下次双击 exe 时以管理员身份运行被替换代码」的提权路径。
rem ============================================================================
setlocal

rem 没有管理员权限就自我提权（父进程等待，保证解压目录不会被提前删除）
whoami /groups 2>nul | find "S-1-16-12288" >nul
if errorlevel 1 (
  powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs -Wait"
  exit /b 0
)

set "SRC=%~dp0"
set "DEST=%ProgramData%\SSD-Workbench"
set "VER={{VERSION}}"

if not exist "%DEST%" mkdir "%DEST%" >nul 2>&1
if not exist "%DEST%" call :fail "无法创建安装目录 %DEST%"

rem 清掉继承权限后重新授权：Administrators / SYSTEM 完全控制，Users 只读执行
icacls "%DEST%" /inheritance:r >nul 2>&1
icacls "%DEST%" /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" >nul 2>&1

set "SYNC=1"
if not exist "%DEST%\version.txt" goto extract
if not exist "%DEST%\app\runtime\node.exe" goto extract
set "OLDVER="
set /p OLDVER=<"%DEST%\version.txt"
if not "%OLDVER%"=="%VER%" goto extract
set "SYNC=0"

:extract
if "%SYNC%"=="0" goto launch

set "OLDPORT=8778"
if exist "%DEST%\port.txt" set /p OLDPORT=<"%DEST%\port.txt"

rem 先请旧版本退出（老版本不校验来源，新版本要求 X-WB-Client 头）
powershell.exe -NoProfile -NonInteractive -Command "try{Invoke-WebRequest -UseBasicParsing -Uri ('http://127.0.0.1:%OLDPORT%/api/shutdown') -Method POST -TimeoutSec 2 -Headers @{'X-WB-Client'='1'} | Out-Null}catch{}" >nul 2>&1

"%SRC%7za.exe" x "%SRC%pkg.7z" -o"%DEST%" -y -bso0 -bsp0 >nul
if errorlevel 1 call :fail "解压失败：请确认磁盘空间足够、杀毒软件没有拦截"
> "%DEST%\version.txt" echo %VER%

rem 旧版装在 %LOCALAPPDATA%：把历史报告搬过来，避免升级后「按序列号复查」是空的
if exist "%LOCALAPPDATA%\SSD-Workbench\app\reports" (
  if not exist "%DEST%\app\reports" mkdir "%DEST%\app\reports" >nul 2>&1
  xcopy "%LOCALAPPDATA%\SSD-Workbench\app\reports\*.*" "%DEST%\app\reports\" /Y /Q >nul 2>&1
)

:launch
rem 启动器随 pkg.7z 解压到受 ACL 保护的安装目录，不再从临时解压目录复制（避免中途被替换）
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%DEST%\boot.ps1"
exit /b 0
:fail
powershell.exe -NoProfile -WindowStyle Hidden -Command "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show('%~1','SSD 验货工作台 · 安装失败')" >nul 2>&1
exit /b 1