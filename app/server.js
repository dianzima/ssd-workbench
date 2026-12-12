'use strict';
/* SSD 检测工作台 - 零依赖本地服务
   调用 CrystalDiskInfo (/CopyExit 静默导出 SMART) 与 CrystalDiskMark 内置引擎 DiskSpd 做真实读写测速。
   只监听 127.0.0.1，不联网、不上传任何数据。 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile, spawn } = require('child_process');
const F = require('./features.js'); // P1 / P2 / 二维码：零依赖离线功能模块

const ROOT = __dirname;
/* 路径自适应：
   便携版(exe)：CrystalDiskInfo / CrystalDiskMark 与 server.js 同级；
   源码版：两工具在上一级 SSD-Tools 目录。
   也可用 SSD_WB_HOME 显式指定。 */
function resolveTools() {
  const cands = [];
  if (process.env.SSD_WB_HOME) cands.push(process.env.SSD_WB_HOME);
  cands.push(ROOT, path.resolve(ROOT, '..'));
  for (const c of cands) {
    if (c && fs.existsSync(path.join(c, 'CrystalDiskInfo', 'DiskInfo64.exe'))) return c;
  }
  return cands.find(Boolean) || ROOT;
}
const TOOLS = resolveTools();
const CDI = path.join(TOOLS, 'CrystalDiskInfo', 'DiskInfo64.exe');
const CDM = path.join(TOOLS, 'CrystalDiskMark', 'DiskMark64.exe');
const DISKSPD = path.join(TOOLS, 'CrystalDiskMark', 'CdmResource', 'DiskSpd', 'DiskSpd64.exe');
const CDI_TXT = path.join(TOOLS, 'CrystalDiskInfo', 'DiskInfo.txt');
const PORT = Number(process.env.SSD_WB_PORT || 8778);
// 实例令牌：托盘据此识别「自己对应的那个服务」，提权重启后旧托盘自动退出，不出现双图标
const INSTANCE_TOKEN = crypto.randomBytes(5).toString('hex');

/* ---------- 请求来源校验 ----------
   服务只服务「本机浏览器直接打开界面」这一个客户端，因此对每个请求做三道校验：
   1) Host 必须是 127.0.0.1 / localhost + 本实例端口：挡住 DNS rebinding（攻击者域名解析到 127.0.0.1 后同源读取数据）；
   2) /api 请求必须带 X-WB-Client 头：HTML 表单与跨站 fetch 都加不了自定义头，而本服务从不返回
      Access-Control-Allow-*，浏览器预检必然失败，跨站请求到此为止；
   3) 浏览器声明跨站（Sec-Fetch-Site 不是 same-origin / none）直接拒绝，作为第 2 条的兜底。
   响应统一补 X-Frame-Options 与 CSP，避免界面被第三方页面 iframe 嵌套后做点击劫持。 */
const CLIENT_HEADER_NAME = 'x-wb-client';
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
    "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
};
function guardRequest(req) {
  // 端口按实际监听端口校验：--once 模式监听随机端口，写死 PORT 会把自己的请求也拦掉
  const port = (server.address() || {}).port || PORT;
  const host = String(req.headers.host || '').toLowerCase();
  if (host !== '127.0.0.1:' + port && host !== 'localhost:' + port) return 'Host 校验未通过（' + (host || '空') + '）';
  const site = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (site && site !== 'same-origin' && site !== 'none') return '拒绝跨站请求（Sec-Fetch-Site=' + site + '）';
  if (String(req.url || '').startsWith('/api/') && String(req.headers[CLIENT_HEADER_NAME] || '') !== '1')
    return '缺少客户端校验头（请通过工作台界面访问）';
  return null;
}
/* 报告目录必须可写：便携版优先写自身目录，落在只读位置时自动回退到用户目录 */
function ensureWritable(p) {
  try { fs.mkdirSync(p, { recursive: true }); fs.accessSync(p, fs.constants.W_OK); return p; }
  catch (e) { return null; }
}
const os = require('os');
const REPORT_DIR = ensureWritable(path.join(ROOT, 'reports')) ||
  ensureWritable(path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'SSD-Workbench', 'reports')) ||
  ensureWritable(path.join(os.tmpdir(), 'SSD-Workbench', 'reports'));
if (!REPORT_DIR) { console.error('无法创建可写的报告目录'); process.exit(1); }

/* ---------- 安全边界：系统盘 / 工作台所在盘禁止写入测试 ---------- */
// 2026-12-01 解除「系统盘禁测」：ALLOW_SYSTEM_DRIVE = true 时，系统盘及其同物理磁盘的分区可在界面选择并检测。
// 回退方式：把 true 改回 false，即恢复原有硬拦截（系统盘 / 同物理盘分区 / 工作台所在盘全部拒绝）。
// 保留的最后一道保险：全盘写入校验对大容量系统盘强制降为 1 GiB，避免写满系统盘把 Windows 写挂。
const ALLOW_SYSTEM_DRIVE = true;
const SYS_LETTER = String(process.env.SystemDrive || 'C:').replace(/[:\\]/g, '').toUpperCase();
function localLetters() {
  const set = new Set([SYS_LETTER]);
  // 系统目录、命令解释器、用户目录、工作台自身所在盘：一律不允许写入测试文件
  for (const v of [process.env.WINDIR, process.env.ComSpec, process.env.USERPROFILE, ROOT]) {
    const m = String(v || '').match(/^\s*([A-Za-z]):/);
    if (m) set.add(m[1].toUpperCase());
  }
  return set;
}
const LOCAL_LETTERS = localLetters();

/* ---------- 标称容量自动识别 ---------- */
const COMMON_GB = [60, 64, 120, 128, 240, 250, 256, 480, 500, 512, 960, 1000, 1024, 2000, 2048, 4000];
function guessNominal(model, sizeGB) {
  const m = String(model || '');
  let x = m.match(/(\d+(?:\.\d+)?)\s*TB\b/i);
  if (x) return { value: Math.round(parseFloat(x[1]) * 1000), source: 'model' };
  x = m.match(/(?:^|[^\d])(\d{2,4})\s*G\s*B?\b/i) || m.match(/(\d{3,4})\s*GB/i);
  if (x) {
    const v = Number(x[1]);
    if (v >= 60 && v <= 4000) return { value: v, source: 'model' };
  }
  const actual = Number(sizeGB) || 0;
  if (actual > 0) {
    // 厂商十进制 GB → Windows 二进制 GiB，约为标称的 93.1%
    const est = actual / 0.9313;
    let best = null;
    for (const c of COMMON_GB) if (best === null || Math.abs(c - est) < Math.abs(best - est)) best = c;
    if (best && Math.abs(best - est) / best < 0.035) return { value: best, source: 'inferred' };
    return { value: Math.round(est / 10) * 10, source: 'inferred' };
  }
  return { value: 0, source: 'none' };
}
function nominalLabel(source) {
  return source === 'manual' ? '手动填写' : source === 'model' ? '按型号自动识别' :
    source === 'inferred' ? '按容量推测（建议核对盘体标签）' : '未识别';
}

/* ---------- SMART 关键属性（用于凭证与坏扇区判定） ---------- */
const SMART_KEY = {
  '05': '重映射扇区', '09': '通电时间', '0C': '通电次数', 'C0': '异常断电', 'C2': '温度',
  'C4': '重映射事件', 'C5': '待处理扇区', 'C6': '不可校正扇区',
  'A1': '有效备用块', 'A4': '擦除计数总计', 'A9': '剩余寿命', 'B1': '磨损程度',
  'E7': 'SSD 剩余寿命', 'E9': '介质磨损', 'F1': '主机写入(LBA)', 'F2': '主机读取(LBA)', 'F5': '闪存写入扇区'
};
function parseSmartAttrs(section) {
  const out = [];
  const re = /^\s*([0-9A-Fa-f]{2})\s+(\S+)\s+(\S+)\s+(\S+)\s+([0-9A-Fa-f]{12})\s+(.+?)\s*$/gm;
  let m;
  while ((m = re.exec(String(section || '')))) {
    const id = m[1].toUpperCase();
    if (!SMART_KEY[id]) continue;
    const dec = parseInt(m[5], 16);
    out.push({ id, label: SMART_KEY[id], name: m[6], cur: m[2], raw: m[5],
      dec: Number.isFinite(dec) ? dec : 0 });
  }
  return out;
}

const PS_DISKS = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$phys = Get-PhysicalDisk
$sysLetter = (([string]$env:SystemDrive).TrimEnd(':')).ToUpper()
if (-not $sysLetter) { $sysLetter = 'C' }
$sysPart = Get-Partition -DriveLetter $sysLetter -ErrorAction SilentlyContinue | Select-Object -First 1
$sysDisk = -1
if ($sysPart) { $sysDisk = [int]$sysPart.DiskNumber }
$out = @()
foreach ($w in (Get-CimInstance Win32_DiskDrive)) {
  $p = $phys | Where-Object { [string]$_.DeviceId -eq [string]$w.Index } | Select-Object -First 1
  $isSysDisk = ([int]$w.Index -eq $sysDisk)
  $vols = @()
  foreach ($part in (Get-Partition -DiskNumber $w.Index)) {
    $v = Get-Volume -DriveLetter $part.DriveLetter
    if ($v -and $v.DriveLetter) {
      $vols += [pscustomobject]@{ letter = [string]$v.DriveLetter; label = [string]$v.FileSystemLabel;
        sizeGB = [math]::Round($v.Size/1GB,1); freeGB = [math]::Round($v.SizeRemaining/1GB,1);
        protected = [bool](([string]$v.DriveLetter).ToUpper() -eq $sysLetter -or $isSysDisk) }
    }
  }
  $bus = if ($p) { [string]$p.BusType } else { '' }
  $usb = ($bus -eq 'USB') -or ($w.PNPDeviceID -match 'USBSTOR')
  $out += [pscustomobject]@{
    index = $w.Index; model = [string]$w.Model; sizeGB = [math]::Round($w.Size/1GB,1);
    bus = $bus; media = if ($p) { [string]$p.MediaType } else { 'Unknown' };
    health = if ($p) { [string]$p.HealthStatus } else { 'Unknown' };
    serial = if ($p) { [string]$p.SerialNumber } else { '' };
    usb = [bool]$usb; pnp = [string]$w.PNPDeviceID; volumes = $vols;
    protected = [bool]$isSysDisk
  }
}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
[pscustomobject]@{ admin = $admin; sysDrive = $sysLetter; sysDisk = $sysDisk; disks = $out } | ConvertTo-Json -Depth 6 -Compress
`;

// 只读 USB 链路体检：从盘符回溯 PnP 父设备链，找出真正的速度瓶颈
// 只看驱动名会误判：经过 USB 2.0 HUB 时 Windows 仍可能显示 UAS 驱动
const PS_LINK = (L) => `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$global:ErrorActionPreference = 'SilentlyContinue'
$global:ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$DriveLetter = '${L}'
$part = Get-Partition -DriveLetter $DriveLetter | Select-Object -First 1
$vol = Get-Volume -DriveLetter $DriveLetter
$w = Get-CimInstance Win32_DiskDrive | Where-Object { [string]$_.Index -eq [string]$part.DiskNumber } | Select-Object -First 1
if (-not $w) { '{"error":"disk not found"}' ; return }
$id = [string]$w.PNPDeviceID
$chain = @()
for ($i = 0; $i -lt 5; $i++) {
  if (-not $id -or $id -match '^HTREE|^ACPI') { break }
  $dev = Get-PnpDevice -InstanceId $id
  if (-not $dev) { break }
  # 一次取出全部属性，避免两次带 -KeyName 的调用触发模块进度输出
  $props = @(Get-PnpDeviceProperty -InstanceId $id)
  $desc = ''; $parentId = ''
  foreach ($pr in $props) {
    if ($pr.KeyName -eq 'DEVPKEY_Device_BusReportedDeviceDesc') { $desc = [string]$pr.Data }
    if ($pr.KeyName -eq 'DEVPKEY_Device_Parent') { $parentId = [string]$pr.Data }
  }
  $chain += [pscustomobject]@{ level = $i; name = [string]$dev.FriendlyName; class = [string]$dev.Class; desc = $desc; id = [string]$id }
  if (-not $parentId) { break }
  $id = $parentId
}
$usb = @($chain | Where-Object { $_.id -match '^USB' })
$extHubs = @($chain | Where-Object { $_.id -match '^USB' -and $_.id -match 'VID_' -and ($_.name -match 'Hub|集线器' -or $_.desc -match 'HUB') })
$slow = @($chain | Where-Object { $_.desc -match '2\\.0 HUB|USB2\\.0|High.Speed|Full.Speed' -or $_.id -match 'ROOT_HUB20' -or $_.name -match 'USB 2\\.0' })
$adapter = @($chain | Where-Object { $_.class -eq 'SCSIAdapter' } | Select-Object -First 1)
$proto = 'BOT'
if ($adapter.Count -gt 0 -and $adapter[0].name -match 'UAS|Attached SCSI') { $proto = 'UASP' }
$bridgeId = ''; $bridgeName = ''; $vidpid = ''
if ($usb.Count -gt 0) {
  $b = @($usb | Where-Object { $_.class -eq 'SCSIAdapter' } | Select-Object -First 1)
  if ($b.Count -eq 0) { $b = @($usb | Select-Object -First 1) }
  $bridgeId = [string]$b[0].id; $bridgeName = [string]$b[0].name
  $m = [regex]::Match($bridgeId, 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})')
  if ($m.Success) { $vidpid = $m.Groups[1].Value + ':' + $m.Groups[2].Value }
}
$rootItem = @($chain | Where-Object { $_.id -match 'ROOT_HUB' } | Select-Object -First 1)
$ctrlItem = @($chain | Where-Object { $_.name -match 'Controller|控制器' } | Select-Object -First 1)
$rootHub = ''; if ($rootItem.Count -gt 0) { $rootHub = [string]$rootItem[0].name }
$controller = ''; if ($ctrlItem.Count -gt 0) { $controller = [string]$ctrlItem[0].name }
$level = 'ok'; $title = ''; $reasons = @(); $advice = @()
if ($usb.Count -eq 0) {
  $level = 'direct'; $title = '内置直连（无 USB 桥接）'
  $reasons += '这块盘直接接在主板 SATA / NVMe 上，速度与 SMART 数据最可信。'
  $advice += '这是测盘真实性能的最佳连接方式，结果可直接与厂商标称值比较。'
} elseif ($slow.Count -gt 0) {
  $level = 'bad'; $title = '链路被 USB 2.0 环节卡住，测出的速度不是盘的真实速度'
  $slowNames = @($slow | ForEach-Object { $_.name + ' ' + $_.desc })
  $reasons += '设备树中发现 USB 2.0 环节：' + ($slowNames -join ' / ')
  $reasons += 'USB 2.0 理论 480Mbps，实际顺序读写通常只有 30–45 MB/s；此时无论盘多快都会被卡在这一档。'
  $advice += '把硬盘盒从 USB 2.0 HUB / 前面板 2.0 口拔下，直接插机箱后面板蓝色 USB 3.0 口。'
  $advice += '后面板不方便时，改用 1–2 米的 USB 3.0 数据线，或带独立供电、明确标注 5Gbps / SS 的 USB 3.0 HUB。'
  $advice += '换好后重跑检测：SATA SSD 顺序读应达 300–450 MB/s；仍低于 100 MB/s 才怀疑盘体或硬盘盒。'
} elseif ($extHubs.Count -gt 0) {
  $level = 'warn'; $title = '经过外接 USB 集线器，5Gbps 带宽被共享'
  $hubNames = @($extHubs | ForEach-Object { $_.name + ' ' + $_.desc })
  $reasons += '链路中间有外接 HUB：' + ($hubNames -join ' / ')
  $reasons += 'HUB 上其他设备会分摊带宽；无独立供电的 HUB 还可能让固态掉盘。'
  $advice += '测速时把硬盘盒直连主板 USB 3.0 口，并暂时拔掉 HUB 上其他设备。'
  $advice += '长期桌面使用请选带电源适配器、明确标注 5Gbps 的 USB 3.0 HUB。'
} elseif ($proto -eq 'BOT') {
  $level = 'warn'; $title = '协议为 BOT（非 UASP），性能与 TRIM 受限'
  $reasons += 'Windows 只识别为「USB 大容量存储设备」，未启用 UASP。'
  $advice += '换支持 UASP 的硬盘盒（桥接芯片如 JMS578 / ASM1153E / RTL9210），并确认线材为 USB 3.0 9 芯。'
} else {
  $level = 'ok'; $title = '链路正常：USB 3.0 直连 + UASP'
  $reasons += '未发现 USB 2.0 环节或外接 HUB，物理链路达到 USB 3.0 SuperSpeed。'
  $advice += '此时测速可用于判断盘体性能（USB 3.0 5Gbps 下 SATA SSD 上限约 400–450 MB/s）。'
}
if ($usb.Count -gt 0) {
  $advice += 'SMART（通电时间 / 写入量 / 寿命）另需两个条件：以管理员运行检测工具，且硬盘盒桥接芯片支持 ATA 透传。'
  $advice += '要拿最权威的 SMART 与盘体真实速度，可把盘从盒里取出直接接主板 SATA3 / M.2 插槽。'
}
[pscustomobject]@{
  ok = $true; drive = $DriveLetter + ':'; model = [string]$w.Model
  volume = [pscustomobject]@{ fs = [string]$vol.FileSystem; label = [string]$vol.FileSystemLabel;
    freeGB = [math]::Round($vol.SizeRemaining/1GB,1); usedGB = [math]::Round(($vol.Size-$vol.SizeRemaining)/1GB,1) }
  protocol = $proto; bridge = $vidpid; bridgeName = $bridgeName
  rootHub = $rootHub; controller = $controller; chain = $chain
  level = $level; title = $title; reasons = $reasons; advice = $advice
} | ConvertTo-Json -Depth 6 -Compress
`;

function ps(script) {
  return new Promise((resolve) => {
    // Windows PowerShell 5.1 把 -Command 当 ANSI 解析，中文脚本会乱码并破坏引号。
    // 改用 -EncodedCommand（UTF-16LE + Base64），中文说明与结论才能安全传入。
    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
      { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024, windowsHide: true, timeout: 60000 },
      (err, stdout) => {
        if (err && !stdout) return resolve(null);
        try {
          let t = String(stdout).trim().replace(/^\uFEFF/, '');
          // PowerShell 偶尔会把进度提示混进 stdout，只保留完整的 JSON 对象
          const s0 = t.indexOf('{'), s1 = t.lastIndexOf('}');
          if (s0 >= 0 && s1 > s0) t = t.slice(s0, s1 + 1);
          resolve(JSON.parse(t));
        } catch (e) { resolve(null); }
      });
  });
}

/* 磁盘扫描短缓存：界面刷新用，写入前的安全检查强制重新扫描（不用缓存） */
let disksCache = null;
async function scanDisks(force) {
  if (!force && disksCache && Date.now() - disksCache.ts < 4000) return disksCache.data;
  const e = await ps(PS_DISKS);
  const data = e || { admin: false, sysDrive: SYS_LETTER, sysDisk: -1, disks: [], error: '磁盘扫描失败' };
  for (const d of (data.disks || [])) {
    const g = guessNominal(d.model, d.sizeGB);
    d.nominalGB = g.value;
    d.nominalSource = g.source;
    // 标出「系统盘所在的整块物理盘」，界面据此加红字提示；解除禁测后不再据此拦截
    d.sysDiskFlag = !!(d.protected || (Number(data.sysDisk) >= 0 && Number(d.index) === Number(data.sysDisk)));
    if (ALLOW_SYSTEM_DRIVE) {
      d.protected = false;
      for (const v of (d.volumes || [])) {
        v.sysVol = !!(v.protected || d.sysDiskFlag);
        v.protected = false;
      }
    }
  }
  disksCache = { ts: Date.now(), data };
  return data;
}

/* 写入前的硬拦截：无论界面怎么点、还是直接调 API / --once，都先过这一关 */
async function guardDrive(letter) {
  const e = await scanDisks(true);
  const L = String(letter || '').replace(/[:\\]/g, '').toUpperCase();
  if (!/^[A-Z]$/.test(L)) return { allowed: false, reason: '盘符无效：' + String(letter) };
  const sysL = String(e.sysDrive || SYS_LETTER).toUpperCase();
  if (!ALLOW_SYSTEM_DRIVE && L === sysL) return { allowed: false, reason: '这是系统盘 ' + L + ':，禁止写入测试文件（后端硬拦截）', env: e };
  if (!ALLOW_SYSTEM_DRIVE && LOCAL_LETTERS.has(L)) return { allowed: false, reason: L + ': 是 Windows 或工作台所在盘，禁止写入测试文件', env: e };
  let disk = null, volume = null;
  for (const d of (e.disks || [])) for (const v of (d.volumes || [])) {
    if (String(v.letter).toUpperCase() === L) { disk = d; volume = v; }
  }
  if (!disk) return { allowed: false, reason: '未找到盘符 ' + L + ': 对应的磁盘，请确认硬盘已插入并已分配盘符', env: e };
  const sameSysDisk = Number(e.sysDisk) >= 0 && Number(disk.index) === Number(e.sysDisk);
  if (!ALLOW_SYSTEM_DRIVE && (disk.protected || volume.protected || sameSysDisk)) {
    return { allowed: false, reason: L + ': 与系统盘同属一块物理磁盘（磁盘 #' + disk.index + '），禁止写入测试文件', env: e };
  }
  return { allowed: true, disk, volume, env: e, nominalGB: disk.nominalGB, nominalSource: disk.nominalSource };
}

/* ---------- USB 链路复测（合并自独立测速脚本） ----------
   换线 / 换口 / 换硬盘盒后一键复测，并保留 CSV 历史做趋势对比。
   脚本只回写 JSON + CSV，服务端不解析中文 stdout，避开 PowerShell 5.1 编码问题。
   本页写盘走 guardDrive()，并额外禁止系统盘 / 工作台所在盘（链路复测只针对外接盘）。 */
const USB_SPEED_PS1 = path.join(ROOT, 'usb_speedtest.ps1');
const USB_HISTORY_CSV = path.join(REPORT_DIR, 'usb_speedtest_history.csv');
const USB_BASELINE = { read: 42.4, write: 40.0, note: '2026-12-02 换线前（经 USB 2.0 Hub）' };
let usbBusy = false; // 链路测速与单盘 / 批量检测互斥，避免同时写盘抢带宽

function usbHistory(file) {
  const rows = [];
  try {
    const txt = fs.readFileSync(file || USB_HISTORY_CSV, 'utf8').replace(/^\uFEFF/, '');
    const lines = txt.split(/\r?\n/);
    // 只有真正的表头才跳过；手工编辑或旧文件无表头时不要吞掉第一条记录
    if (/^"?Time"?\s*,\s*"?Drive"?/i.test(lines[0] || '')) lines.shift();
    for (const line of lines) {
      if (!line.trim()) continue;
      // 轻量 CSV 解析：父设备路径等字段可能带引号与逗号
      const cells = []; let cur = '', q = false;
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (c === '"') { if (q && line[i + 1] === '"') { cur += '"'; i++; } else q = !q; }
        else if (c === ',' && !q) { cells.push(cur); cur = ''; }
        else cur += c;
      }
      cells.push(cur);
      if (cells.length < 6) continue;
      rows.push({
        time: cells[0], drive: cells[1], sizeMiB: Number(cells[2]) || 0,
        writeThrough: Number(cells[3]) || 0, normalWrite: Number(cells[4]) || 0,
        unbufferedRead: Number(cells[5]) || 0,
        parent: cells[6] || '', hubType: cells[7] || ''
      });
    }
  } catch (e) { /* 历史文件尚未生成时返回空数组 */ }
  return rows.slice(-500); // 长期手动复测也不让历史无上限地撑大响应与图表
}

function runUsbSpeed(letter, sizeMB) {
  return new Promise((resolve) => {
    if (!fs.existsSync(USB_SPEED_PS1)) return resolve({ ok: false, error: '未找到测速模块 usb_speedtest.ps1' });
    const jf = path.join(os.tmpdir(), 'ssd_wb_usb_' + crypto.randomBytes(5).toString('hex') + '.json');
    const args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', USB_SPEED_PS1,
      '-Drive', letter + ':', '-SizeMB', String(sizeMB), '-ResultJson', jf, '-HistoryPath', USB_HISTORY_CSV];
    execFile('powershell.exe', args,
      { encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, windowsHide: true, timeout: 420000 },
      (err, stdout, stderr) => {
        let out = null;
        try { out = JSON.parse(fs.readFileSync(jf, 'utf8').replace(/^\uFEFF/, '')); } catch (e) {}
        try { fs.unlinkSync(jf); } catch (e) {}
        if (!out) return resolve({ ok: false, error: '测速脚本未返回结构化结果',
          detail: String(stderr || (err && err.message) || '').slice(0, 400) });
        resolve(out);
      });
  });
}

// PnP 模块首次加载较慢，链路拓扑在插拔前不变，缓存 10 分钟
const linkCache = new Map();
async function linkInfo(letter, force) {
  const key = String(letter).toUpperCase();
  const hit = linkCache.get(key);
  if (!force && hit && Date.now() - hit.ts < 10 * 60 * 1000) return hit.data;
  const data = await ps(PS_LINK(key));
  if (data && data.ok) linkCache.set(key, { ts: Date.now(), data });
  return data;
}

function nowStr() { return new Date().toLocaleTimeString('zh-CN', { hour12: false }); }
function ts() { const d = new Date(); return d.toISOString().replace(/[:T]/g, '-').slice(0, 19); }
function n(v) { return Number(String(v == null ? '' : v).replace(/[, ]/g, '')) || 0; }

// 管理员身份只需探测一次；CDI 的 manifest 是 requireAdministrator，权限决定能否读到 SMART
let IS_ADMIN = null;
async function ensureAdmin() {
  if (IS_ADMIN === null) { const e = await ps(PS_DISKS); IS_ADMIN = !!(e && e.admin); }
  return IS_ADMIN;
}

/* ---------- CrystalDiskInfo: 静默导出 SMART 文本 ---------- */
/* CDI 固定把 DiskInfo.txt 写在自身目录，多盘并发时会互相覆盖 / 误删；
   用一条 Promise 链串行化，单盘行为不变，为多盘同时检测预留并发安全。 */
let cdiChain = Promise.resolve();
function runCDI() {
  const task = cdiChain.then(() => doCDI());
  cdiChain = task.then(() => {}, () => {});
  return task;
}
async function doCDI() {
  const admin = await ensureAdmin();
  return new Promise((resolve) => {
    let settled = false, poll = null, timer = null;
    const finish = (note) => {
      if (settled) return; settled = true;
      if (poll) clearInterval(poll);
      if (timer) clearTimeout(timer);
      let text = '';
      try { text = fs.readFileSync(CDI_TXT, 'utf8'); } catch (e) {}
      try { fs.unlinkSync(CDI_TXT); } catch (e) {}
      resolve({ ok: !!text, admin, note, text });
    };
    try { fs.unlinkSync(CDI_TXT); } catch (e) {}
    const env = Object.assign({}, process.env);
    // 管理员进程直接继承高完整性令牌；普通进程用 RunAsInvoker 避免静默 UAC 挂起
    if (!admin) env.__COMPAT_LAYER = 'RunAsInvoker';
    let child;
    try { child = spawn(CDI, ['/CopyExit'], { cwd: path.dirname(CDI), windowsHide: true, env }); }
    catch (e) { return finish('启动失败: ' + e.message); }
    child.on('error', (e) => finish('启动失败: ' + e.message));
    child.on('exit', (code) => setTimeout(() => finish('退出码 ' + code), 400));
    // 文件刚出现时可能只写了一半：等大小连续两次不变再读，避免拿到截断的 SMART 文本
    let lastLen = -1, stable = 0;
    poll = setInterval(() => {
      let len = -1;
      try { len = fs.statSync(CDI_TXT).size; } catch (e) { return; }
      if (len <= 0) return;
      if (len === lastLen) stable++; else { stable = 0; lastLen = len; }
      if (stable >= 2) { try { child.kill(); } catch (e) {} finish('已导出 DiskInfo.txt（' + len + ' 字节，大小已稳定）'); }
    }, 200);
    timer = setTimeout(() => { try { child.kill(); } catch (e) {} finish(admin ? '超时' : '超时（需管理员权限）'); }, admin ? 20000 : 6000);
  });
}

// /CopyExit 会把所有磁盘写进同一份 DiskInfo.txt，必须先按盘符 / 型号切出目标盘那一段
function parseCDI(text, target) {
  const src = String(text || '');
  const norm = (s) => String(s == null ? '' : s).toLowerCase().replace(/[\s_\-]/g, '');
  let parts = src.split(/(?=^\s*\(\d+\)\s+\S)/m).filter(x => x.trim());
  if (parts.length <= 1) parts = src.split(/^\s*[-=]{20,}\s*$/m).filter(x => /Health Status|健康状况|Model\s*[:：]/i.test(x));
  if (!parts.length) parts = [src];
  const letter = String((target && target.drive) || '').replace(/[:\\]/g, '').toUpperCase();
  const model = norm(target && target.model);
  let section = null, picked = 'none';
  if (letter) for (const p of parts) {
    const dl = (p.match(/Drive Letter\s*[:：]\s*(.+)/i) || [])[1] || '';
    if (dl.toUpperCase().indexOf(letter) >= 0) { section = p; picked = 'letter'; break; }
  }
  // 型号匹配只在长度足够时做包含比较：过短的字符串（如 "x"）会命中任意型号，等于乱认盘
  if (!section && model && model.length >= 4) for (const p of parts) {
    const m = norm((p.match(/(?:^|\n)\s*Model\s*[:：]\s*(.+)/i) || [])[1] || '');
    if (!m) continue;
    if (m === model || (model.length >= 6 && (m.indexOf(model) >= 0 || model.indexOf(m) >= 0))) {
      section = p; picked = 'model'; break;
    }
  }
  // 只有一块盘时整段文本就是目标盘；多块盘又没按盘符 / 型号定位到时，绝不猜测——
  // 猜错的代价是把 A 盘的 SMART 算到 B 盘头上，验货结论直接作废。
  if (!section) {
    if (parts.length <= 1) { section = parts[0] || src; picked = 'only'; }
    else { section = src; picked = 'fallback'; }
  }
  const g = (re) => { const m = section.match(re); return m ? m[1].trim() : null; };
  const health = g(/(?:Health Status|健康状况|健康状态)\s*[:：]\s*(.+)/);
  let life = g(/(?:Remaining Life|Life Left|剩余寿命)\s*[:：]\s*([\d.]+)/);
  if (!life && health) { const m = health.match(/\((\d+(?:\.\d+)?)\s*%\)/); if (m) life = m[1]; }
  return {
    health, temp: g(/(?:Temperature|温度)\s*[:：]\s*(-?[\d.]+)/),
    hours: g(/(?:Power On Hours|通电时间)\s*[:：]\s*([\d,]+)/),
    count: g(/(?:Power On Count|通电次数)\s*[:：]\s*([\d,]+)/),
    writes: g(/(?:Total Host Writes|Host Writes|主机写入总量|主机总写入)\s*[:：]\s*([\d,]+)/),
    life,
    model: g(/(?:Model|型号)\s*[:：]\s*(.+)/),
    firmware: g(/(?:Firmware|固件)\s*[:：]\s*(.+)/),
    serial: g(/(?:Serial Number|序列号)\s*[:：]\s*(.+)/),
    iface: g(/(?:Interface|接口)\s*[:：]\s*(.+)/),
    transfer: g(/(?:Transfer Mode|传输模式)\s*[:：]\s*(.+)/),
    section: section.slice(0, 12000), matched: picked !== 'fallback', picked, sections: parts.length
  };
}

/* ---------- DiskSpd: 真实读写测速（CrystalDiskMark 的引擎） ---------- */
function parseDiskSpd(out) {
  const i = out.indexOf('<Results>');
  const x = i >= 0 ? out.slice(i) : out;
  const rb = Number((x.match(/<ReadBytes>(\d+)<\/ReadBytes>/) || [])[1] || 0);
  const wb = Number((x.match(/<WriteBytes>(\d+)<\/WriteBytes>/) || [])[1] || 0);
  const t = Number((x.match(/<TestTimeSeconds>([\d.]+)<\/TestTimeSeconds>/) || [])[1] || 0);
  if (!t) return { error: '未解析到测试结果' };
  return { readMBs: +(rb / t / 1e6).toFixed(1), writeMBs: +(wb / t / 1e6).toFixed(1),
    seconds: t, bytes: rb + wb };
}
function runBench(file, writeRatio, sizeMB, seconds, onTick) {
  return new Promise((resolve) => {
    const args = ['-c' + sizeMB + 'M', '-d' + seconds, '-b1M', '-o8', '-t1', '-W0',
      '-Sh', '-w' + writeRatio, '-Rxml', file];
    let out = '';
    let child;
    try { child = spawn(DISKSPD, args, { windowsHide: true }); }
    catch (e) { return resolve({ error: e.message }); }
    const timer = setInterval(onTick, 250);
    child.stdout.on('data', (d) => { out += d.toString('utf8'); });
    child.stderr.on('data', (d) => { out += d.toString('utf8'); });
    child.on('error', (e) => { clearInterval(timer); resolve({ error: e.message }); });
    child.on('close', () => { clearInterval(timer); resolve(parseDiskSpd(out)); });
  });
}

/* ---------- 写入-回读校验：发现坏块 / 扩容盘回绕 ---------- */
/* 每个 4 MiB 数据块的内容必须彼此不同：若所有块都写同一份 pattern，扩容盘「写满后回绕覆盖」
   会把 A 块写到 B 块的位置，回读时字节仍然相等，校验必然通过，等于测不出回绕。
   这里用随机种子 + 块号派生每块内容，逐块比对；块号同时写进块头，块错位一定被识别。 */
const VERIFY_BLOCK = 4 * 1024 * 1024;
function blockPattern(seed, i) {
  const b = Buffer.allocUnsafe(VERIFY_BLOCK);
  seed.copy(b);
  b.writeUInt32LE(i >>> 0, 0);
  b.writeUInt32LE((Math.imul(i >>> 0, 2654435761) >>> 0), 4);
  b.writeUInt32LE(((i >>> 0) ^ 0xA5A5A5A5) >>> 0, 8);
  return b;
}
async function verifyData(file, mb, onTick) {
  // 用异步分块 IO：避免同步读写阻塞事件循环，导致进度轮询请求超时
  try {
    const blocks = Math.max(1, Math.round(mb / 4));
    const seed = crypto.randomBytes(VERIFY_BLOCK);
    const wh = await fs.promises.open(file, 'w');
    try {
      for (let i = 0; i < blocks; i++) {
        await wh.write(blockPattern(seed, i), 0, VERIFY_BLOCK, i * VERIFY_BLOCK);
        onTick(i + 1, blocks);
        await new Promise(r => setImmediate(r));
      }
      await wh.sync();
    } finally { await wh.close(); }
    const rh = await fs.promises.open(file, 'r');
    const buf = Buffer.alloc(VERIFY_BLOCK);
    let bad = 0;
    try {
      for (let i = 0; i < blocks; i++) {
        const { bytesRead } = await rh.read(buf, 0, VERIFY_BLOCK, i * VERIFY_BLOCK);
        if (bytesRead !== VERIFY_BLOCK || !buf.equals(blockPattern(seed, i))) bad++;
        onTick(blocks + i + 1, blocks * 2);
        await new Promise(r => setImmediate(r));
      }
    } finally { await rh.close(); }
    return { verifiedMB: blocks * 4, blocks, badBlocks: bad, ok: bad === 0,
      method: '每块独立内容（含块号），可发现块错位与容量回绕' };
  } catch (e) { return { error: e.message, ok: false }; }
}

/* ---------- 判读：盘体异常 / 疑似以旧充新 / 全新正常 三分级 ----------
   旧版把「盘旧」和「盘坏」混成一句「建议退换」，二手盘会被误读成故障盘。
   现在严格分开：defects=盘体质量问题，usage=新旧/使用痕迹，reviews=检测条件不足。 */
const FRESH_LIMIT = { hours: 10, count: 20, writes: 50, lifePct: 95 };
/* 寿命分界与判读口径、报告文案必须一致：
   >=95% 视为未磨损（与「全新盘」口径一致）；80%~95% 属已磨损，归入「使用痕迹」而不是质量缺陷；
   <80% 才按盘体状态处理。寿命将尽和「盘坏了」是两件事，混在一起会给卖家送去反驳理由。 */
const LIFE_DEFECT_PCT = 80;
function judge(d) {
  const defects = [], usage = [], reviews = [], notes = [];
  const defect = (t) => defects.push(t);
  const review = (t) => reviews.push(t);
  const hasHealth = !!(d.cdi && d.cdi.ok);
  const c = hasHealth ? (d.cdi.data || {}) : {};
  // 多盘机器上没能按盘符 / 型号定位到目标盘段落时，这段 SMART 可能属于别的盘，一律不采信
  const smartTrusted = hasHealth && c.matched !== false;
  const attrs = smartTrusted ? parseSmartAttrs(c.section) : [];
  const badSectors = attrs.filter(a => ['05', 'C4', 'C5', 'C6'].indexOf(a.id) >= 0 && a.dec > 0);
  const num = (v) => (v === null || v === undefined || v === '') ? null : n(v);
  // SMART 不可信时连使用痕迹一起作废：宁可给「需复核」，也不能拿别的盘的通电时间给人下结论
  const hours = smartTrusted ? num(c.hours) : null;
  const count = smartTrusted ? num(c.count) : null;
  const writes = smartTrusted ? num(c.writes) : null;
  const life = smartTrusted ? num(c.life) : null;
  const temp = num(c.temp);

  if (!hasHealth) {
    review(d.admin
      ? 'SMART 健康数据未读取：管理员下 CDI 仍未导出，多为桥接芯片不透传或工具未响应'
      : 'SMART 健康数据未读取：当前为普通权限，请点「以最高权限重启工作台」并在 UAC 弹窗点「是」');
  } else if (!smartTrusted) {
    review('检测到 ' + (c.sections || 2) + ' 块盘的 SMART，未能按盘符 / 型号定位到目标盘段落，' +
      '本段数据可能是别的盘，健康 / 通电 / 写入量均不采信；请拔出其他盘后重测');
  } else {
    // CDI 中文语言包：GOOD=良好 / CAUTION=警告 / BAD=不良，英文为 Good / Caution / Bad
    if (/不良|损坏|异常|Bad/i.test(c.health || '')) defect('健康状态为「' + (c.health || '不良') + '」，盘体已不可靠，立即停止使用并备份');
    else if (/警告|注意|Caution/i.test(c.health || '')) defect('健康状态为「' + (c.health || '警告') + '」，已有 SMART 属性越线，建议退换');
    if (badSectors.length) defect('SMART 坏扇区 / 重映射计数非零（' +
      badSectors.map(a => a.id + ' ' + a.label + '=' + a.dec).join('、') + '），盘体存在物理缺陷');
    if (life !== null && life < LIFE_DEFECT_PCT) defect('剩余寿命仅 ' + life + '%，已接近寿命终点（低于 ' + LIFE_DEFECT_PCT + '%）');
    if (temp !== null && temp >= 70) review('温度 ' + temp + '℃，需改善散热后复测');
  }

  // 使用痕迹三项合并成一条，避免同一件事重复报警；且与「盘坏」严格区分
  const heavy = (hours !== null && hours > 100) || (count !== null && count > 100) || (writes !== null && writes > 500);
  const light = (hours !== null && hours >= FRESH_LIMIT.hours) || (count !== null && count >= FRESH_LIMIT.count) ||
    (writes !== null && writes >= FRESH_LIMIT.writes) ||
    (life !== null && life < FRESH_LIMIT.lifePct && life >= LIFE_DEFECT_PCT);
  const usageText = '通电 ' + (hours === null ? '—' : hours) + ' 小时 / ' + (count === null ? '—' : count) +
    ' 次 / 主机写入 ' + (writes === null ? '—' : writes) + ' GB';
  if (heavy) usage.push(usageText + '：三项由硬盘自身记录，出厂检测不可能产生，非全新盘');
  else if (light) usage.push(usageText + '：略高于全新盘阈值，建议向卖家确认是否为抽检 / 展示盘');
  // 寿命是磨损指标，单独提示，不混进「坏盘」结论
  if (life !== null && life < FRESH_LIMIT.lifePct && life >= LIFE_DEFECT_PCT)
    usage.push('剩余寿命 ' + life + '%，低于全新盘 ' + FRESH_LIMIT.lifePct + '% 基准（属磨损，不是故障）');

  if (d.capacity && d.capacity.ratio !== null) {
    if (d.capacity.ratio < 0.9) defect('系统认到容量仅为标称的 ' + (d.capacity.ratio * 100).toFixed(1) + '%，疑似虚标容量');
    else notes.push('认到容量为标称的 ' + (d.capacity.ratio * 100).toFixed(1) + '%（十进制→二进制换算约 93% 属正常）');
  } else notes.push('未取得标称容量基准，容量比对未执行');

  if (d.verify && d.verify.ok === false) defect('写入-回读校验失败：' + (d.verify.badBlocks || '?') +
    ' 个数据块不一致（每块内容不同，可排除块错位 / 容量回绕的干扰），疑似坏块或虚标容量');
  // 能力边界写进判读依据：64 MiB / 1 GiB 档位只覆盖盘首一段，虚标容量盘只有写到真实容量之外才会露馅
  if (d.cfg && d.cfg.verify !== false && (d.cfg.verifyLevel === '64' || d.cfg.verifyLevel === '1024'))
    notes.push('本次写入-回读校验为 ' + (d.cfg.verifyLevel === '64' ? '64 MiB' : '1 GiB') +
      ' 档，只覆盖盘首一段；要确认整盘真实容量，需用「全盘」档或 h2testw 类工具写满复测');
  const bus = String((d.device && d.device.bus) || '').toUpperCase();
  // 内置直连盘与 USB 外接盘的物理上限完全不同，判读基准必须按总线自动切换
  const internal = !!(d.device && !d.device.usb) && (bus === 'SATA' || bus === 'NVME' || bus === 'SAS' || bus === 'RAID' || bus === '');
  const linkBad = !internal && !!(d.link && d.link.level === 'bad');
  const linkShared = !internal && !!(d.link && d.link.level === 'warn');
  const usb2 = !internal && (d.usbMode === 'USB 2.0' || linkBad);
  const rMin = bus === 'NVME' ? 1000 : internal ? 300 : 200;
  const wMin = bus === 'NVME' ? 800 : internal ? 200 : 150;
  const basis = internal
    ? (bus === 'NVME' ? '内置 NVMe 直连：顺序读 ≥1000 / 写 ≥800 MB/s'
      : '内置 SATA III 直连：顺序读 ≥300 / 写 ≥200 MB/s 为正常，良好约 450–560 MB/s（接口上限约 600 MB/s）')
    : 'USB 外接：顺序读 ≥200 / 写 ≥150 MB/s（USB 3.0 正常约 300–450 MB/s）';
  if (d.bench) {
    if (d.bench.read && !d.bench.read.error && !usb2 && d.bench.read.readMBs < rMin)
      review('顺序读 ' + d.bench.read.readMBs + ' MB/s 低于基准（' + basis + '），建议复核接口与设置');
    if (d.bench.write && !d.bench.write.error && !usb2 && d.bench.write.writeMBs < wMin)
      review('顺序写 ' + d.bench.write.writeMBs + ' MB/s 低于基准（' + basis + '），建议复核接口与设置');
    if (linkBad) notes.push('链路体检发现 USB 2.0 环节，速度不参与盘体判定，请先换接口复测');
    else if (!internal && d.usbMode === 'USB 2.0') notes.push('当前按 USB 2.0 接口处理，速度不参与判定');
  }
  if (linkShared) notes.push('链路经过外接 HUB 或协议受限：' + d.link.title);

  let category, level, title, summary;
  if (defects.length) {
    category = 'defect'; level = 'bad';
    title = '⚠ 盘体异常，建议停用并退换';
    summary = '检测到 ' + defects.length + ' 项盘体异常，与新旧无关，属于质量问题。' +
      (usage.length ? ' 另外该盘也存在使用痕迹。' : '');
  } else if (usage.length) {
    category = 'used'; level = 'warn';
    title = heavy ? '△ 盘体状态良好，但存在明显使用痕迹（疑似以旧充新）'
      : '△ 盘体状态良好，但有轻微使用痕迹（建议与卖家确认）';
    summary = heavy
      ? '速度、健康、寿命、坏块校验均正常 —— 盘没坏；但 SMART 记录显示这块盘上过机、写过数据，不是全新盘。' +
        '问题在于「是否按新盘售卖」，不在盘体质量。'
      : '盘体各项检测均正常；SMART 使用记录略高于全新盘阈值（多于出厂检测、远低于日常使用），' +
        '建议与卖家确认是否为抽检 / 展示盘，不宜直接下「以旧充新」结论。';
    if (linkBad) summary += ' 速度项因 USB 链路受限不参与判定。';
  } else if (linkBad) {
    category = 'incomplete'; level = 'warn';
    title = '△ 速度受链路限制，需先换接口复测';
    summary = '已测出的容量与数据校验仍有效，但速度结果被 USB 2.0 链路压制，不能用来判断盘的好坏。';
  } else if (reviews.length) {
    category = 'incomplete'; level = 'warn';
    title = '△ 数据不足，需补齐条件后复核';
    summary = '未发现盘体异常，但有 ' + reviews.length + ' 项检测条件未满足，暂不能下「全新 / 二手」结论。';
  } else {
    category = 'fresh'; level = 'ok';
    title = '✓ 全新盘，未发现异常';
    summary = 'SMART 使用记录符合全新盘特征（通电 / 通电次数 / 主机写入 / 剩余寿命均在阈值内），' +
      '速度、容量、健康与数据校验均未发现问题。';
  }
  const catLabel = { defect: '盘体异常', used: heavy ? '疑似以旧充新' : '存在使用痕迹',
    fresh: '全新正常', incomplete: '需复核' }[category];

  const actions = [];
  if (category === 'defect') {
    defects.forEach(x => actions.push(x + '。'));
    actions.push('立即停止写入，先备份盘上已有数据，保留本报告与 SMART 原文作为退换货凭证。');
    actions.push('以「盘体故障 / 健康异常」为由申请退换；健康数据读取自硬盘固件，本软件只读取、不改写。');
  } else if (category === 'used') {
    actions.push(usage[0] + '。');
    actions.push('盘体状态正常：健康 ' + (c.health || '—') + '、剩余寿命 ' + (life === null ? '—' : life + '%') +
      '、数据校验 ' + (d.verify && d.verify.ok ? '通过（坏块 0）' : '未执行') + '、顺序读/写 ' +
      (d.bench && d.bench.read && !d.bench.read.error ? d.bench.read.readMBs : '—') + ' / ' +
      (d.bench && d.bench.write && !d.bench.write.error ? d.bench.write.writeMBs : '—') + ' MB/s，可正常使用。');
    if (heavy) {
      actions.push('若商品页标注「全新 / 未拆封」：属描述不符。保存商品页截图、订单截图、盘体序列号照片，申请退货退款。');
      actions.push('卖家若称「出厂测试」：出厂测试不会达到上百小时通电、上百次通电、数 TB 写入，这三项是硬盘自身记录。');
      actions.push('若本来就是明示的低价拆机盘：损耗低、寿命满格、满速，可以留用；建议全盘擦除后重新分区。');
    } else {
      actions.push('轻微使用痕迹常见于抽检 / 展示 / 退换货盘：先请卖家书面说明来源，再决定是否退换，不建议直接认定以旧充新。');
    }
    actions.push('可点「打印 A4 退换货凭证」，一页纸含关键数据、证据清单与交涉话术，直接发卖家或平台。');
  } else if (category === 'fresh') {
    actions.push('按全新盘验货通过，可正常分区使用；重要资料仍建议另做备份。');
  } else {
    reviews.forEach(x => actions.push(x + '。'));
    actions.push('按上述提示补齐条件后重跑一次检测，再下结论。');
  }
  if (d.link && d.link.advice && (linkBad || linkShared)) actions.unshift(...d.link.advice.slice(0, 3));
  if (category !== 'incomplete') notes.forEach(x => actions.push(x + '。'));
  actions.push('保留本报告作为验货凭证，建议 3 个月后复查一次。');

  const tiers = [
    { label: '① 盘体状态', value: defects.length ? ('异常 · ' + defects.length + ' 项')
      : (smartTrusted ? '良好' : hasHealth ? 'SMART 未能定位' : 'SMART 未读到'),
      level: defects.length ? 'bad' : (smartTrusted ? 'ok' : 'idle') },
    { label: '② 新旧程度', value: heavy ? '明显使用痕迹' : light ? '轻微使用痕迹' : (smartTrusted ? '符合全新盘' : '无法判断'),
      level: (heavy || light) ? 'warn' : (smartTrusted ? 'ok' : 'idle') },
    { label: '③ 综合结论', value: catLabel, level: level }
  ];
  const evidence = {
    model: (d.device && d.device.model) || '', serial: c.serial || (d.device && d.device.serial) || '',
    firmware: c.firmware || '', drive: (d.cfg && d.cfg.drive) || '',
    health: c.health || '', temp, hours, count, writes, life,
    read: d.bench && d.bench.read && !d.bench.read.error ? d.bench.read.readMBs : null,
    write: d.bench && d.bench.write && !d.bench.write.error ? d.bench.write.writeMBs : null,
    verify: d.verify || null, capacity: d.capacity || null,
    actualGB: d.capacity ? d.capacity.actualGB : null,
    ratio: d.capacity && d.capacity.ratio !== null ? d.capacity.ratio : null,
    smartAttrs: attrs.slice(0, 12), admin: !!d.admin,
    reportFile: d.reportFile || '', time: d.finishedAt ? new Date(d.finishedAt).toLocaleString('zh-CN', { hour12: false })
      : new Date().toLocaleString('zh-CN', { hour12: false })
  };
  return { level, category, categoryLabel: catLabel, title, summary, actions, basis, tiers,
    defects, usage, reviews, notes, evidence, usageLevel: heavy ? 'heavy' : light ? 'light' : (hasHealth ? 'none' : 'unknown') };
}

/* ---------- 任务调度 ---------- */
const jobs = new Map();
/* 任务表不可能无限增长：跑完 6 小时的任务连结果一起释放，总量压在 200 条以内。
   同时只允许一个检测任务在跑——两路 DiskSpd 会互抢带宽，写盘还会叠加发热与寿命消耗。 */
const JOB_TTL_MS = 6 * 60 * 60 * 1000;
const MAX_JOBS = 200;
function runningJob() { for (const j of jobs.values()) if (j.state === 'running') return j; return null; }
function pruneJobs() {
  const now = Date.now(), done = [];
  for (const [id, j] of jobs) {
    const t = new Date(j.startedAt).getTime() || 0;
    if (j.state === 'running') continue;
    if (now - t > JOB_TTL_MS) jobs.delete(id); else done.push([t, id]);
  }
  done.sort((a, b) => a[0] - b[0]);
  while (jobs.size > MAX_JOBS && done.length) jobs.delete(done.shift()[1]);
}
function log(job, msg) { job.logs.push('[' + nowStr() + '] ' + msg); if (job.logs.length > 200) job.logs.shift(); }
function startStep(job, key, name, pct) {
  const s = { key, name, status: 'running', pct };
  job.steps.push(s); job.phase = name; job.percent = pct; log(job, '开始：' + name);
  return s;
}
function endStep(job, s, ok, detail) {
  s.status = ok ? 'done' : 'warn'; s.detail = detail;
  log(job, (ok ? '完成：' : '跳过/受限：') + s.name + (detail ? ' — ' + detail : ''));
}
function tickRange(from, to, seconds, job) {
  const t0 = Date.now();
  return () => {
    const r = Math.min(1, (Date.now() - t0) / (seconds * 1000));
    job.percent = Math.min(to - 1, Math.round(from + (to - from) * r));
  };
}

async function runJob(job) {
  const cfg = job.cfg;
  const tmp = [];
  const tmpDirs = [];
  const mkTemp = (tag) => {
    // Windows: path.join('C:', 'x') => 'C:x'（相对路径），必须显式写盘符后的反斜杠。
    // 优先在盘根建独立目录 _ssd_wb_tmp，避免把临时文件摊在根目录；建不出来再退回盘根、
    // 再退回该盘上的用户临时目录。
    let dir = null;
    const sub = cfg.drive + '\\_ssd_wb_tmp';
    try { fs.mkdirSync(sub, { recursive: true }); dir = sub + '\\'; }
    catch (e) { dir = cfg.drive + '\\'; }
    try {
      const probe = dir + '_ssd_wb_probe_' + job.id;
      fs.writeFileSync(probe, ''); fs.unlinkSync(probe);
      if (dir !== cfg.drive + '\\') tmpDirs.push(sub);
    } catch (e) {
      dir = path.join(cfg.drive + '\\', 'Users', process.env.USERNAME || '', 'AppData', 'Local', 'Temp') + '\\';
      log(job, '盘根目录不可写，测试文件改用 ' + dir);
    }
    let f = dir + '_ssd_wb_' + job.id + '_' + tag + '.tmp';
    if (fs.existsSync(f)) f = dir + '_ssd_wb_' + job.id + '_' + tag + '_' + Date.now() + '.tmp';
    tmp.push(f);
    activeTemps.add(f); saveTemps();   // 先记账再写盘：被强杀时下次启动才知道该删什么
    return f;
  };
  const cleanup = () => {
    tmp.forEach(f => { try { fs.unlinkSync(f); } catch (e) {} activeTemps.delete(f); });
    saveTemps();
    // 自己建的临时目录用完即删（目录非空说明有残留，留着比误删安全）
    tmpDirs.forEach(d => { try { fs.rmdirSync(d); } catch (e) {} });
  };
  const out = { device: null, disks: [], cdi: null, smart: null, capacity: null,
    bench: {}, verify: null, usbMode: cfg.usbMode || '', notes: [] };

  try {
    // 1 扫描（写入前重新扫描一次，不复用界面缓存）
    let s = startStep(job, 'scan', '扫描磁盘并确认目标', 5);
    const env = await scanDisks(true);
    const disks = (env && env.disks) || [];
    out.disks = disks;
    out.admin = !!(env && env.admin);
    let disk = null;
    const letter = String(cfg.drive || '').replace(/[:\\]/g, '').toUpperCase();
    for (const d of disks) for (const v of (d.volumes || [])) {
      if (String(v.letter).toUpperCase() === letter) { disk = d; out.volume = v; }
    }
    if (!disk) { endStep(job, s, false, '未找到盘符 ' + cfg.drive + ' 对应的磁盘'); job.state = 'failed'; job.error = '目标盘不存在或已拔出'; return; }
    // 第二道硬拦截：即使绕过 /api/run 直接构造任务，也绝不对系统盘 / 同物理盘分区写测试文件
    const sameSysDisk = Number(env.sysDisk) >= 0 && Number(disk.index) === Number(env.sysDisk);
    if (!ALLOW_SYSTEM_DRIVE && (letter === String(env.sysDrive || SYS_LETTER).toUpperCase() || LOCAL_LETTERS.has(letter) ||
        disk.protected || out.volume.protected || sameSysDisk)) {
      endStep(job, s, false, '已拦截：目标盘受写保护');
      job.state = 'failed';
      job.error = '写保护拦截：' + letter + ': 是系统盘 / 与系统盘同属磁盘 #' + disk.index +
        '，或为工作台所在盘。为防误写，本次未创建任何测试文件。';
      log(job, job.error);
      return;
    }
    out.device = disk;
    job.percent = 12;
    endStep(job, s, true, disk.model + ' / ' + disk.bus + ' / ' + disk.sizeGB + ' GB / ' + cfg.drive);

    // 1b 外接盘才需要回溯 USB 链路；内置直连盘没有桥接瓶颈，跳过耗时的 PnP 遍历
    s = startStep(job, 'link', disk.usb ? 'USB 链路体检（只读）' : '确认内置直连（只读）', 12);
    if (disk.usb) {
      out.link = await linkInfo(letter);
      if (out.link && out.link.title) {
        log(job, '链路体检：' + out.link.title + '（协议 ' + out.link.protocol + '）');
        endStep(job, s, true, out.link.title);
      } else endStep(job, s, false, '链路信息读取失败，不影响后续测速');
    } else {
      out.link = { level: 'direct', title: '内置 ' + (disk.bus || '') + ' 直连（无 USB 桥接）',
        protocol: disk.bus || 'SATA/NVMe', chain: [], advice: [], reasons: [], volume: null };
      log(job, '目标盘为内置直连，跳过 USB 链路回溯，速度按接口上限判读');
      endStep(job, s, true, out.link.title);
    }
    job.percent = 18;

    // 2 健康（CDI 静默导出 + 系统 SMART 兜底）
    s = startStep(job, 'health', '调用 CrystalDiskInfo 读取健康信息', 18);
    const cdi = await runCDI();
    if (cdi.ok) {
      const data = parseCDI(cdi.text, { drive: cfg.drive, model: disk.model });
      out.cdi = { ok: true, data, note: cdi.note, textLen: cdi.text.length, admin: cdi.admin, matched: data.matched };
      out.cdiRaw = cdi.text;
      endStep(job, s, true, '已导出 DiskInfo.txt（' + cdi.text.length + ' 字节）' +
        (data.matched ? '，已按盘符 ' + cfg.drive + ' 定位目标盘' : '，未定位到目标盘段落'));
    } else {
      out.cdi = { ok: false, note: cdi.note, admin: cdi.admin };
      out.notes.push('CrystalDiskInfo 未能导出 SMART：' + cdi.note + '。请点「以最高权限重启工作台」并在 UAC 弹窗点「是」。');
      endStep(job, s, false, out.notes[out.notes.length - 1]);
    }
    // 系统 SMART 兜底（只读）
    const smartScript = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n$ErrorActionPreference='Stop'\ntry{$c=Get-PhysicalDisk -DeviceId ${Number(disk.index)} | Get-StorageReliabilityCounter;[pscustomobject]@{temp=$c.Temperature;hours=$c.PowerOnHours;wear=$c.Wear;readErr=$c.ReadErrorsTotal;writeErr=$c.WriteErrorsTotal}|ConvertTo-Json -Compress}catch{'{"error":"access denied"}'}`;
    out.smart = await ps(smartScript);
    if (out.smart && !out.smart.error) log(job, '系统 SMART 计数器补充读取成功');
    job.percent = 30;

    // 3 容量校验（只读）
    s = startStep(job, 'capacity', '核对认到容量（排除扩容盘）', 34);
    // 扩容盘判定要对比整盘容量，不能用某个分区的容量（否则系统盘会被误判）
    const actual = Number(disk.sizeGB) || Number(out.volume && out.volume.sizeGB);
    const manual = Number(cfg.nominalGB) || 0;
    // 用户没填时按型号 / 容量自动补一个标称值，避免「标称未填 → 扩容盘无判定基准」
    const auto = guessNominal(disk.model, actual);
    const nominal = manual || auto.value;
    const nominalSource = manual ? 'manual' : auto.source;
    out.capacity = { actualGB: actual, nominalGB: nominal, nominalSource,
      ratio: nominal > 0 ? +(actual / nominal).toFixed(4) : null };
    endStep(job, s, true, nominal > 0
      ? '系统认到 ' + actual + ' GB / 标称 ' + nominal + ' GB = ' + (out.capacity.ratio * 100).toFixed(1) +
        '%（标称来源：' + nominalLabel(nominalSource) + '）'
      : '系统认到 ' + actual + ' GB（未能识别标称容量，不做扩容判定）');
    job.percent = 40;

    // 4 顺序读测速
    const seconds = cfg.seconds || 3, sizeMB = cfg.sizeMB || 512;
    s = startStep(job, 'read', '顺序读测速（DiskSpd，无缓存）', 40);
    const rf = mkTemp('read');
    out.bench.read = await runBench(rf, 0, sizeMB, seconds, tickRange(40, 50, seconds + 2, job));
    endStep(job, s, !out.bench.read.error, out.bench.read.error || ('顺序读 ' + out.bench.read.readMBs + ' MB/s'));
    job.percent = 52;

    // 5 顺序写测速
    s = startStep(job, 'write', '顺序写测速（DiskSpd，写穿）', 52);
    const wf = mkTemp('write');
    out.bench.write = await runBench(wf, 100, sizeMB, seconds, tickRange(52, 62, seconds + 2, job));
    endStep(job, s, !out.bench.write.error, out.bench.write.error || ('顺序写 ' + out.bench.write.writeMBs + ' MB/s'));
    job.percent = 62;

    // 6 4K 随机性能（P1 选测）：QD32 / 4 线程，反映开机与启动软件的真实体验
    const want4k = cfg.rand4k === true || cfg.rand4k === '1';
    if (want4k) {
      s = startStep(job, 'rand4k', '4K 随机读写测速（DiskSpd）', 62);
      const qf = mkTemp('4k');
      out.bench.randRead = await F.run4K(DISKSPD, qf, Math.min(seconds, 5), 0, tickRange(62, 67, seconds + 2, job));
      out.bench.randWrite = await F.run4K(DISKSPD, qf, Math.min(seconds, 5), 100, tickRange(67, 72, seconds + 2, job));
      endStep(job, s, !out.bench.randRead.error,
        '4K 随机读 ' + (out.bench.randRead.iops || '—') + ' IOPS / ' + (out.bench.randRead.mbs || '—') +
        ' MB/s，写 ' + (out.bench.randWrite.iops || '—') + ' IOPS');
      job.percent = 72;
    } else { job.percent = 72; log(job, '按设置跳过 4K 随机测速'); }

    // 7 持续分块写入（P1 选测）：观察 SLC 缓存耗尽后的掉速趋势
    const sustainedMB = Math.min(8192, Math.max(0, Number(cfg.sustainedMB) || 0));
    if (sustainedMB >= 256) {
      s = startStep(job, 'sustained', '持续写入 ' + sustainedMB + ' MB（近缓外趋势）', 72);
      const sf = mkTemp('sustained');
      out.bench.sustained = await F.runSustained(sf, sustainedMB,
        (cur, total) => { job.percent = 72 + Math.round(10 * cur / total); }, 128);
      const sw = out.bench.sustained;
      endStep(job, s, !sw.error, sw.error || ('首段 ' + sw.firstMBs + ' → 末段 ' + sw.lastMBs +
        ' MB/s，掉速 ' + sw.dropPct + '%'));
      job.percent = 82;
    } else { job.percent = 82; log(job, '按设置跳过持续写入测速'); }

    // 8 分档写入-回读校验（P1）：全盘档必须有前端二次确认，后端再兜一次
    let verifyLevel = String(cfg.verifyLevel || '64');
    if (!['64', '1024', 'full'].includes(verifyLevel)) verifyLevel = '64';
    if (verifyLevel === 'full' && cfg.fullConfirm !== true) {
      verifyLevel = '1024';
      log(job, '全盘校验缺少二次确认，已自动降为 1 GiB 档');
    }
    // 解除禁测后的兜底：系统盘绝不跑「全盘写入校验」，否则会把 C 盘可用空间写满，Windows 会异常
    if (verifyLevel === 'full' && (disk.sysDiskFlag || out.volume.sysVol)) {
      verifyLevel = '1024';
      log(job, '⚠ 目标盘是系统盘：全盘写入校验已强制降为 1 GiB，避免写满系统盘导致 Windows 异常');
    }
    const plan = F.planVerify({ verify: cfg.verify !== false, verifyLevel }, out.volume);
    if (plan.enabled) {
      s = startStep(job, 'verify', '写入-回读数据校验（' + plan.label + '）', 82);
      if (plan.warn) log(job, '警告：' + plan.warning);
      const vf = mkTemp('verify');
      out.verify = await verifyData(vf, plan.mb, (cur, total) => {
        job.percent = 82 + Math.round(10 * cur / total);
      });
      out.verify.level = verifyLevel;
      endStep(job, s, out.verify.ok === true, out.verify.error || ('校验 ' + out.verify.verifiedMB + ' MB，坏块 ' + out.verify.badBlocks));
      job.percent = 92;
    } else { job.percent = 92; log(job, '按设置跳过写入-回读校验'); }

    // 9 先定文件名、再判读：二维码与凭证里才能带上自己的报告编号
    out.finishedAt = new Date().toISOString();
    out.jobId = job.id;
    out.startedAt = job.startedAt;
    out.logs = job.logs.slice();
    out.cfg = { drive: cfg.drive, sizeMB, seconds, verify: cfg.verify !== false, usbMode: out.usbMode,
      nominalGB: out.capacity ? out.capacity.nominalGB : 0,
      nominalSource: out.capacity ? out.capacity.nominalSource : 'none',
      verifyLevel, rand4k: want4k, sustainedMB };
    const base = '检测报告-' + ts() + '-' + job.id;
    out.reportFile = path.join(REPORT_DIR, base + '.html');
    out.resultFile = path.join(REPORT_DIR, base + '.json');
    out.voucherFile = path.join(REPORT_DIR, '验货凭证-' + ts() + '-' + job.id + '.html');
    out.labelFile = path.join(REPORT_DIR, '盘贴二维码标签-' + ts() + '-' + job.id + '.html');

    s = startStep(job, 'judge', '汇总判读', 92);
    out.verdict = judge(out);
    endStep(job, s, true, out.verdict.title);
    job.percent = 96;

    // 10 SMART 明细 / 二维码 / 标签 / 报告 / 凭证 一次生成（P1 + P2 + 新增）
    s = startStep(job, 'report', '生成报告、凭证与盘贴二维码', 97);
    const cdiSection = (out.cdi && out.cdi.ok && out.cdi.data && out.cdi.data.section) || '';
    out.augment = {
      ready: true,
      smartRows: F.smartRows(parseSmartAttrs(cdiSection)),
      qrBrief: F.qrFor(out, 'brief'),
      qrFull: F.qrFor(out, 'full')
    };
    fs.writeFileSync(out.reportFile, buildReport(out), 'utf8');
    fs.writeFileSync(out.voucherFile, buildVoucher(out), 'utf8');
    const one = F.labelItem(out, 'brief');
    fs.writeFileSync(out.labelFile,
      F.labelPage([one, one, one, one], 'SSD 盘贴二维码标签 · ' + (out.device.model || '目标盘')), 'utf8');
    const saved = Object.assign({}, out);
    delete saved.cdiRaw; delete saved.augment; delete saved.logs;
    if (saved.cdi && saved.cdi.data) saved.cdi.data = Object.assign({}, saved.cdi.data, { raw: undefined });
    fs.writeFileSync(out.resultFile, JSON.stringify(saved, null, 2), 'utf8');
    endStep(job, s, true, path.basename(out.reportFile) + ' + 凭证 + 二维码标签（' +
      out.augment.qrBrief.modules + '×' + out.augment.qrBrief.modules + ' 模块）');
    job.result = out; job.state = 'done'; job.percent = 100;
    log(job, '检测完成：' + out.verdict.title);
  } catch (e) {
    job.state = 'failed'; job.error = e.message; log(job, '错误：' + e.message);
  } finally {
    cleanup();
    log(job, '临时测试文件已清理');
  }
}

/* ---------- 中文报告 ---------- */
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c])); }
function buildReport(d) {
  const v = d.verdict || { level: 'idle', title: '检测未完成', summary: '', actions: [] };
  const dev = d.device || {};
  const c = (d.cdi && d.cdi.ok && d.cdi.data) || {};
  const rows = [
    ['目标盘', (dev.model || '—') + ' / ' + (dev.bus || '—')],
    ['目标盘符 / 容量', (d.cfg ? d.cfg.drive : '—') + ' / ' + (d.capacity ? d.capacity.actualGB : '—') + ' GB'],
    ['卷标 / 文件系统', d.link && d.link.volume ? ((d.link.volume.label || '无') + ' / ' + (d.link.volume.fs || '—') + ' · 已用 ' + d.link.volume.usedGB + ' GB') : '—'],
    ['USB 链路体检', d.link ? (d.link.title + ' · 协议 ' + d.link.protocol + (d.link.bridge ? ' · 桥接 ' + d.link.bridge : '')) : '未检测'],
    ['标称容量', d.capacity && d.capacity.nominalGB
      ? d.capacity.nominalGB + ' GB（' + nominalLabel(d.capacity.nominalSource) + '）' : '未识别'],
    ['结论分类', v.categoryLabel || '—'],
    ['健康状态', c.health || (d.smart && !d.smart.error ? '系统 SMART 已读取' : '未读取（需管理员 / 硬盘盒透传）')],
    ['温度', c.temp ? c.temp + ' ℃' : (d.smart && d.smart.temp ? d.smart.temp + ' ℃' : '—')],
    ['通电时间 / 次数', (c.hours || '—') + ' h / ' + (c.count || '—') + ' 次'],
    ['主机写入量', c.writes ? c.writes + ' GB' : '—'],
    ['剩余寿命', c.life ? c.life + ' %' : '—'],
    ['顺序读 / 写', (d.bench && d.bench.read && !d.bench.read.error ? d.bench.read.readMBs : '—') + ' / ' +
      (d.bench && d.bench.write && !d.bench.write.error ? d.bench.write.writeMBs : '—') + ' MB/s'],
    ['数据校验', d.verify ? (d.verify.ok ? '通过（' + d.verify.verifiedMB + ' MB，坏块 0）' : '未通过，坏块 ' + d.verify.badBlocks) : '未执行'],
    ['测速参数', d.cfg ? (d.cfg.sizeMB + ' MB 数据 / 1 线程 / 队列 8 / 1 MB 块 / ' + d.cfg.seconds +
      ' 秒（DiskSpd -Sh 禁用缓存，与 CrystalDiskMark 默认 8 队列 5 轮不同，数值不能直接对比）') : '—'],
    ['运行身份', d.admin ? '管理员（CDI / SMART 可完整读取）' : '普通用户（SMART 受限，建议以最高权限重启）'],
    ['速度判读基准', v.basis || '—'],
    ['SMART 目标盘定位', d.cdi && d.cdi.ok ? (d.cdi.matched ? '已按盘符 / 型号定位到目标盘段落' : '未定位到目标盘段落，数值可能属于其他磁盘') : '—']
  ];
  const css = 'body{font-family:"Microsoft YaHei",sans-serif;color:#1f2937;margin:34px;line-height:1.7}h1{font-size:22px;border-bottom:3px solid #0f766e;padding-bottom:10px}h2{font-size:16px;margin-top:24px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{border:1px solid #ddd;padding:7px 9px;text-align:left}th{background:#f3f4f6;width:32%}.v{padding:14px;border-radius:8px;font-size:17px;font-weight:700}.ok{background:#e8f6ec;color:#15803d}.warn{background:#fef3c7;color:#b45309}.bad{background:#fee2e2;color:#b91c1c}.idle{background:#f3f4f6;color:#6b7280}.m{color:#6b7280;font-size:12px}li{margin-bottom:6px}pre{background:#f8fafc;padding:10px;font-size:11px;white-space:pre-wrap}' +
    '.tiers{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:10px 0 14px}.tier{border:1px solid #ddd;border-radius:8px;padding:9px 11px;font-size:12px}.tier b{display:block;font-size:13px;margin-bottom:2px}' +
    '.tier.ok{background:#e8f6ec;color:#15803d}.tier.warn{background:#fef3c7;color:#b45309}.tier.bad{background:#fee2e2;color:#b91c1c}.tier.idle{background:#f3f4f6;color:#6b7280}' +
    'table.sm{font-size:12px}table.sm th{width:auto;white-space:nowrap}table.sm tr.bad{background:#fee2e2;color:#b91c1c}' +
    'table.sm tr.warn{background:#fef3c7;color:#b45309}table.sm code{font-size:11px}' +
    '@media print{@page{size:A4;margin:14mm}}';
  const secs = ['一', '二', '三', '四', '五', '六', '七', '八'];
  let si = 0; const H = (t) => '<h2>' + secs[si++] + '、' + t + '</h2>';
  const smartRaw = (d.cdi && d.cdi.ok && d.cdi.data && d.cdi.data.section) || '';
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>硬盘检测报告</title><style>' + css +
    '</style></head><body><h1>硬盘检测报告</h1><p class="m">生成时间：' + esc(new Date().toLocaleString('zh-CN')) +
    ' · 工作台：CrystalDiskInfo 9.9.5 + CrystalDiskMark 引擎 DiskSpd · 全程本机离线</p>' +
    H('结论') + '<div class="v ' + v.level + '">' + esc(v.title) + '<div style="font-size:13px;font-weight:400">' + esc(v.summary) + '</div></div>' +
    ((v.tiers || []).length ? '<div class="tiers">' + v.tiers.map(t =>
      '<div class="tier ' + t.level + '"><b>' + esc(t.label) + '</b>' + esc(t.value) + '</div>').join('') + '</div>' : '') +
    H('检测结果') + '<table>' + rows.map(r => '<tr><th>' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>').join('') + '</table>' +
    (d.link && d.link.level !== 'direct' ? H('USB 链路明细') + '<p class="m">' + esc(d.link.title) + ' · 协议 ' + esc(d.link.protocol) +
      ' · 根集线器 ' + esc(d.link.rootHub || '—') + ' · 控制器 ' + esc(d.link.controller || '—') + '</p>' +
      '<table>' + (d.link.chain || []).map(x => '<tr><th>第 ' + x.level + ' 层 · ' + esc(x.class) + '</th><td>' + esc(x.name) +
        (x.desc ? ' [' + esc(x.desc) + ']' : '') + '<br><span class="m">' + esc(x.id) + '</span></td></tr>').join('') + '</table>' +
      (d.link.reasons || []).map(x => '<p class="m">· ' + esc(x) + '</p>').join('') : '') +
    (smartRaw ? H('SMART 原始信息（CrystalDiskInfo /CopyExit 导出）') +
      '<p class="m">以下为目标盘段落的完整文本，可人工核对 05 重映射扇区、0C 通电次数、F1/F2 主机写入量、E7 剩余寿命等属性。</p>' +
      '<pre>' + esc(smartRaw) + '</pre>' : '') +
    H('行动清单') + '<ul>' + (v.actions || []).map(a => '<li>' + esc(a) + '</li>').join('') + '</ul>' +
    H('判定依据') + '<p class="m">' + esc(v.basis || '') +
      '；通电时间小于 10 小时、通电次数小于 20、写入量小于 50 GB、剩余寿命不低于 95% 视为全新；' +
      '剩余寿命低于 80% 按接近寿命终点处理；认到容量不低于标称 90% 时排除容量虚标（厂商十进制与 Windows 二进制换算约 93% 属正常）；' +
      '温度达到 70℃ 需散热；写入-回读校验逐块比对，不一致提示坏块或容量回绕；USB 2.0 链路下速度不参与判定。</p>' +
    F.reportBlocks(d) +
    H('执行日志') + '<pre>' + esc((d.logs || []).join('\n')) + '</pre>' +
    '<p class="m" style="margin-top:26px">报告由本机离线工作台自动生成，未上传任何数据。' +
      '同目录另有《验货凭证》一页 A4（含证据清单与交涉话术），也可在界面点「打印 A4 退换货凭证」打开。</p></body></html>';
}

/* ---------- A4 一页验货 / 退换货凭证 ----------
   单独落盘成 HTML：可直接打印或另存 PDF，含关键数据、证据清单、交涉话术。 */
function buildVoucher(d) {
  const v = d.verdict || {};
  const e = v.evidence || {};
  const dev = d.device || {}, cap = d.capacity || {};
  const cat = v.category || 'incomplete';
  const isUsed = cat === 'used', isBad = cat === 'defect', isFresh = cat === 'fresh';
  const isLight = isUsed && v.usageLevel === 'light';
  const fmt = (x, unit) => (x === null || x === undefined || x === '' ? '—' : x + (unit || ''));
  const ratio = (cap.ratio !== null && cap.ratio !== undefined) ? (cap.ratio * 100).toFixed(1) + '%' : '—';
  const headTitle = isLight ? '使用痕迹复核 · 验货凭证' : isUsed ? '疑似以旧充新 · 退换货凭证' :
    isBad ? '盘体异常 · 退换货凭证' : isFresh ? '全新盘验货合格凭证' : '硬盘验货凭证（需复核）';
  const bannerCls = isBad ? 'bad' : isUsed ? 'used' : isFresh ? 'ok' : 'warn';
  const bannerText = isLight
    ? '盘体状态良好、性能正常；SMART 使用记录略高于全新盘阈值，建议向卖家确认是否为抽检 / 展示盘，不宜直接认定以旧充新。'
    : isUsed ? '盘体状态良好、性能正常，但 SMART 记录显示该盘已有明显使用痕迹，与「全新未拆封」的商品描述不符。'
      : isBad ? '检测到盘体异常，属于质量问题，建议停止使用并退换。'
        : isFresh ? '各项检测符合全新盘特征，未发现异常，验货通过。'
          : '检测条件未齐备，暂不能判定新旧，需补齐条件后复核。';
  const talk = isLight
    ? '收到硬盘后检测，CrystalDiskInfo 显示通电 ' + fmt(e.hours, ' 小时') + '、通电 ' + fmt(e.count, ' 次') +
      '、主机写入 ' + fmt(e.writes, ' GB') + '，略高于全新盘的常规范围。请说明该盘是否为抽检 / 展示 / 退换货盘；' +
      '上述数值是硬盘自身 SMART 记录，检测软件无法修改，检测报告与原始记录已留存。'
    : isUsed
      ? '收到硬盘后仅做检测，CrystalDiskInfo 显示通电 ' + fmt(e.hours, ' 小时') + '、通电 ' + fmt(e.count, ' 次') +
        '、主机写入 ' + fmt(e.writes, ' GB') + '，与商品页标注的「全新 / 未拆封」不符。上述数值是硬盘自身 SMART 记录，检测软件无法修改；' +
        '检测报告与 SMART 原始记录已留存，申请退货退款。'
    : isBad
      ? '收到硬盘后检测发现盘体异常（' + (v.defects || []).join('；') + '），与健康的全新盘不符。' +
        '检测报告与 SMART 原始记录已留存，申请退货退款。'
      : isFresh
        ? '该盘已完成通电时间、通电次数、主机写入量、容量、顺序读写与写入-回读校验，结果符合全新盘特征，验货通过。'
        : '该盘当前检测条件不足（' + (v.reviews || []).join('；') + '），暂无法判定新旧，需补齐条件后复测。';
  const pair = (a, b, c, f) => '<tr><th>' + esc(a) + '</th><td class="w35">' + esc(b) +
    '</td><th>' + esc(c) + '</th><td>' + esc(f) + '</td></tr>';
  const infoRows = [
    pair('型号', e.model || dev.model || '—', '序列号', e.serial || '—'),
    pair('固件 / 接口', (e.firmware || '—') + ' / ' + (dev.bus || '—'), '目标盘符', e.drive || '—'),
    pair('认到容量', fmt(cap.actualGB, ' GB'), '标称容量', fmt(cap.nominalGB, ' GB') + '（' + nominalLabel(cap.nominalSource) + '）'),
    pair('容量比', ratio, '检测时间', e.time || '—'),
    pair('检测工具', 'CrystalDiskInfo 9.9.5 + CrystalDiskMark 引擎 DiskSpd', '运行身份',
      e.admin ? '管理员（SMART 完整）' : '普通权限（SMART 可能受限）')
  ].join('');
  const evidenceRows = [
    pair('通电时间', fmt(e.hours, ' 小时'), '通电次数', fmt(e.count, ' 次')),
    pair('主机写入量', fmt(e.writes, ' GB'), '剩余寿命', fmt(e.life, ' %')),
    pair('健康状态', e.health || '未读取', '温度', fmt(e.temp, ' ℃')),
    pair('顺序读 / 写', fmt(e.read, ' MB/s') + ' / ' + fmt(e.write, ' MB/s'), '写入-回读校验',
      e.verify ? (e.verify.ok ? '通过（' + (e.verify.verifiedMB || '—') + ' MB，坏块 0）'
        : '未通过，坏块 ' + (e.verify.badBlocks || '?')) : '未执行')
  ].join('');
  const wanted = ['05', '09', '0C', 'C5', 'C6', 'A9', 'F1', 'F2', 'C0'];
  const attrs = (e.smartAttrs || []).filter(a => wanted.indexOf(a.id) >= 0).slice(0, 8);
  const attrTable = attrs.length ? '<h2>三、SMART 关键属性原文（由硬盘固件记录）</h2><table>' +
    '<tr><th style="width:8%">ID</th><th style="width:42%">属性</th><th>原始值（十六进制 / 十进制）</th></tr>' +
    attrs.map(a => '<tr><td>' + esc(a.id) + '</td><td>' + esc(a.name || a.label) +
      '</td><td>' + esc(a.raw) + ' / ' + a.dec + '</td></tr>').join('') + '</table>' : '';
  const checklist = [
    '本凭证 + 正式检测报告 HTML（含 SMART 原始信息全文）',
    'CrystalDiskInfo 界面截图（可见型号、序列号、通电 / 写入量）',
    '商品详情页「全新 / 正品 / 未拆封」描述截图',
    '订单截图、物流信息与开箱照片',
    '盘体标签 / 序列号照片（与 SMART 序列号核对）'
  ];
  const css = '@page{size:A4;margin:12mm}*{box-sizing:border-box}' +
    'body{font:11.5px/1.5 "Microsoft YaHei","SimSun",sans-serif;color:#111;margin:0}' +
    'h1{font-size:17px;text-align:center;margin:0 0 2px;letter-spacing:1px}' +
    '.sub{text-align:center;color:#555;font-size:10.5px;margin:0 0 8px}' +
    '.banner{border:2px solid #b45309;background:#fffbeb;padding:7px 10px;font-size:12.5px;font-weight:700;margin-bottom:8px;line-height:1.5}' +
    '.banner.ok{border-color:#15803d;background:#e8f6ec;color:#14532d}' +
    '.banner.bad{border-color:#b91c1c;background:#fee2e2;color:#7f1d1d}' +
    '.banner.warn{border-color:#b45309}' +
    'h2{font-size:11.5px;border-left:4px solid #0f766e;padding-left:6px;margin:8px 0 4px}' +
    'table{width:100%;border-collapse:collapse;font-size:11px;margin-bottom:2px}' +
    'th,td{border:1px solid #cbd5e1;padding:3px 6px;text-align:left}' +
    'th{background:#f1f5f9;color:#334155;width:15%;white-space:nowrap}td.w35{width:35%}' +
    '.small{font-size:10.5px;color:#475569;margin:5px 0}' +
    '.quote{border:1px dashed #64748b;background:#f8fafc;padding:6px 9px;font-size:11px;line-height:1.6}' +
    'ul{margin:3px 0;padding-left:18px}li{margin:1px 0}' +
    '.foot{display:flex;justify-content:space-between;border-top:1px solid #94a3b8;padding-top:6px;margin-top:8px;font-size:10.5px;color:#334155}' +
    '.noprint{text-align:center;margin:10px 0 0}.noprint button{font:12px "Microsoft YaHei";padding:5px 14px;margin:0 4px;cursor:pointer}' +
    '@media print{.noprint{display:none}body{font-size:11px}}';
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>' + esc(headTitle) +
    '</title><style>' + css + '</style></head><body>' +
    '<h1>' + esc(headTitle) + '</h1>' +
    '<p class="sub">本机离线检测 · 数据未上传 · 检测时间 ' + esc(e.time || '—') + ' · 报告编号 ' + esc(d.jobId || '—') + '</p>' +
    '<div class="banner ' + bannerCls + '">结论：' + esc(v.categoryLabel || '—') + '　｜　' + esc(v.title || '') +
    '<br><span style="font-weight:400;font-size:11.5px">' + esc(bannerText) + '</span></div>' +
    '<h2>一、盘体与检测信息</h2><table>' + infoRows + '</table>' +
    '<h2>二、关键证据（SMART 由硬盘自身记录，检测软件只读取、不能修改）</h2><table>' + evidenceRows + '</table>' +
    attrTable +
    '<h2>' + (attrTable ? '四' : '三') + '、建议一并留存的证据清单</h2><ul>' +
    checklist.map(x => '<li>□ ' + esc(x) + '</li>').join('') + '</ul>' +
    '<h2>' + (attrTable ? '五' : '四') + '、可直接复制的交涉话术</h2><div class="quote">' + esc(talk) + '</div>' +
    '<p class="small">判定依据：通电 &lt;10 小时、通电次数 &lt;20、主机写入 &lt;50 GB、剩余寿命 ≥95% 视为全新；' +
    '剩余寿命 &lt;80% 按接近寿命终点处理；认到容量 ≥ 标称 90% 视为容量相符' +
    '（厂商十进制与 Windows 二进制换算约 93% 属正常）；速度判读：' + esc(v.basis || '—') +
    '；写入-回读逐块比对不一致提示坏块或容量回绕。本报告只描述检测结果，不构成对卖家的主观指控。</p>' +
    ((d.augment && d.augment.qrBrief) ?
      '<div style="display:flex;gap:4mm;align-items:center;border:1px solid #cbd5e1;padding:2.5mm 3mm;margin:2mm 0">' +
      '<div style="width:23mm;flex:none">' + d.augment.qrBrief.svg.replace(/width="\d+" height="\d+"/, 'width="23mm" height="23mm"') + '</div>' +
      '<div style="font-size:10.5px;line-height:1.55"><b>盘贴二维码 · 手机扫码看结果</b><br>' +
      '内容为自包含文本（型号 / 结论 / 容量 / 通电 / 写入 / 速度），不联网、不依赖本机服务；' +
      '界面「打印盘贴标签」可生成 A4 可剪贴标签页。打印请保持 100% 原尺寸。</div></div>' : '') +
    '<div class="foot"><span>检测方签字：________________</span><span>日期：______年____月____日</span>' +
    '<span>报告文件：' + esc(e.reportFile ? path.basename(e.reportFile) : '—') + '</span></div>' +
    '<div class="noprint"><button onclick="window.print()">打印本页 / 另存为 PDF</button>' +
    '<button onclick="window.close()">关闭</button></div>' +
    '</body></html>';
}

/* ---------- 批量任务（P1）：顺序逐盘检测，避免多盘同时测速争抢芯片组上行带宽 ---------- */
const batches = new Map();
/* 批次同样不能无限堆积：跑完 6 小时、或总量超过 20 个时丢最早的已完成批次 */
function pruneBatches() {
  const now = Date.now(), done = [];
  for (const [id, b] of batches) {
    const t = new Date(b.startedAt).getTime() || 0;
    if (b.state === 'running') continue;
    if (now - t > 6 * 60 * 60 * 1000) batches.delete(id); else done.push([t, id]);
  }
  done.sort((a, b) => a[0] - b[0]);
  while (batches.size > 20 && done.length) batches.delete(done.shift()[1]);
}
function newJob(cfg) {
  cfg.sizeMB = Math.min(4096, Math.max(64, Number(cfg.sizeMB) || 512));
  cfg.seconds = Math.min(10, Math.max(2, Number(cfg.seconds) || 3));
  const id = crypto.randomBytes(4).toString('hex');
  const job = { id, state: 'running', percent: 0, phase: '初始化', steps: [], logs: [],
    startedAt: new Date().toISOString(), cfg, result: null };
  jobs.set(id, job);
  log(job, '任务创建：目标 ' + cfg.drive + '，测试大小 ' + cfg.sizeMB + ' MB');
  return job;
}
async function runBatch(b) {
  for (let i = 0; i < b.drives.length; i++) {
    const drive = b.drives[i], item = b.items[i];
    b.phase = '正在检测 ' + drive + '（' + (i + 1) + '/' + b.drives.length + '）';
    b.percent = Math.round(i / b.drives.length * 100);
    const guard = await guardDrive(drive);
    if (!guard.allowed) { item.state = 'skipped'; item.error = guard.reason; continue; }
    const cfg = Object.assign({}, b.cfg, { drive, nominalGB: 0, fullConfirm: false });
    // 批量下不做全盘写入校验（会把每块盘写满、耗时以天计），自动降为 1 GiB
    if (cfg.verifyLevel === 'full') cfg.verifyLevel = '1024';
    const job = newJob(cfg);
    item.jobId = job.id; item.state = 'running';
    log(job, '批次 ' + b.id + ' 第 ' + (i + 1) + ' 块；写保护检查通过：' + guard.disk.model);
    await runJob(job);
    item.state = job.state; item.error = job.error || ''; item.result = job.result;
  }
  b.state = 'done'; b.percent = 100; b.phase = '批次完成，可导出台账与全部盘贴标签';
}
function allResults() {
  const out = [];
  let files = [];
  try { files = fs.readdirSync(REPORT_DIR).filter(f => f.toLowerCase().endsWith('.json')); } catch (e) {}
  for (const f of files) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(REPORT_DIR, f), 'utf8'));
      if (j && j.device && j.verdict) out.push(j);
    } catch (e) {}
  }
  out.sort((a, b) => String(a.finishedAt || '').localeCompare(String(b.finishedAt || '')));
  return out;
}
function html(res, text, code) {
  const b = Buffer.from(text, 'utf8');
  res.writeHead(code || 200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
    'Content-Length': b.length });
  res.end(b);
}

/* ---------- HTTP ---------- */
function json(res, obj, code) {
  const b = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(code || 200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
  res.end(b);
}
function body(req) {
  return new Promise(resolve => {
    let s = '', over = false;
    req.on('data', d => {
      if (over) return;
      s += d;
      if (s.length > 1024 * 1024) { s = ''; over = true; } // 本服务只收小 JSON，超限直接丢弃
    });
    req.on('end', () => {
      if (over) return resolve({});
      try { resolve(JSON.parse(s || '{}')); } catch (e) { resolve({}); }
    });
  });
}
const server = http.createServer(async (req, res) => {
  for (const k in SEC_HEADERS) res.setHeader(k, SEC_HEADERS[k]);
  const denied = guardRequest(req);
  if (denied) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end(denied);
  }
  const u = new URL(req.url, 'http://127.0.0.1');
  const p = u.pathname;
  try {
    if (p === '/' || p === '/index.html') {
      const b = fs.readFileSync(path.join(ROOT, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(b);
    }
    if (p === '/api/env') {
      const admin = await ensureAdmin();
      return json(res, { admin, port: PORT, instance: INSTANCE_TOKEN,
        tools: { cdi: fs.existsSync(CDI), cdm: fs.existsSync(CDM), diskspd: fs.existsSync(DISKSPD) },
        node: process.version, offline: true,
        sysDrive: SYS_LETTER, protected: (ALLOW_SYSTEM_DRIVE ? [] : Array.from(LOCAL_LETTERS)),
        features: { writeGuard: true, threeTier: true, autoNominal: true, voucher: true,
          smartTable: true, verifyLevels: true, rand4k: true, bench4k: true, sustained: true,
          batch: true, ledger: true, history: true, zip: true, exportZip: true, glossary: true,
          qr: true, label: true,
          usbSpeed: fs.existsSync(USB_SPEED_PS1), usbHistory: true,
          tray: process.platform === 'win32' && process.env.SSD_WB_TRAY !== '0' },
        reportDir: REPORT_DIR,
        cdiNote: admin ? 'CDI 可静默导出完整 SMART' : 'CDI 强制 requireAdministrator：当前 SMART 读取受限',
        elevateScript: fs.existsSync(path.join(ROOT, '最高权限启动工作台.cmd')) });
    }
    if (p === '/api/disks') {
      const d = await scanDisks(u.searchParams.get('refresh') === '1');
      d.localLetters = Array.from(LOCAL_LETTERS);
      return json(res, d);
    }
    if (p === '/api/link') {
      const letter = String(u.searchParams.get('drive') || '').replace(/[^A-Za-z]/g, '').toUpperCase().slice(0, 1);
      if (!letter) return json(res, { error: '请选择有效盘符' }, 400);
      const r = await linkInfo(letter, u.searchParams.get('refresh') === '1');
      return json(res, r || { error: '链路体检失败' });
    }
    if (p === '/api/precheck' && req.method === 'POST') {
      const cfg = await body(req);
      const g = await guardDrive(cfg.drive);
      const L = String(cfg.drive || '').replace(/[:\\]/g, '').toUpperCase();
      return json(res, {
        admin: !!(g.env && g.env.admin), found: !!g.disk, allowed: g.allowed, protected: !g.allowed,
        reason: g.reason || '', target: g.disk ? { disk: g.disk, volume: g.volume } : null,
        nominalGB: g.nominalGB || 0, nominalSource: g.nominalSource || 'none',
        writable: g.allowed ? fs.existsSync(L + ':\\') : false,
        message: g.allowed
          ? ('目标盘已识别：' + g.disk.model + '；写保护检查通过，标称容量 ' +
            (g.nominalGB ? g.nominalGB + ' GB（' + nominalLabel(g.nominalSource) + '）' : '未识别') + '。此步骤未写入任何数据')
          : (g.reason || '目标盘不可检测')
      });
    }
    if (p === '/api/run' && req.method === 'POST') {
      const cfg = await body(req);
      if (!cfg.drive || !/^[A-Za-z]:?$/.test(String(cfg.drive).trim())) return json(res, { error: '请选择有效盘符' }, 400);
      cfg.drive = String(cfg.drive).trim().replace(/[:\\]/g, '').toUpperCase() + ':';
      pruneJobs();
      const busy = runningJob();
      if (busy) return json(res, { error: '已有检测任务在进行中（' + busy.cfg.drive + '），请等它跑完再开始', busyJob: busy.id }, 409);
      if (usbBusy) return json(res, { error: 'USB 链路复测进行中，请等它跑完再开始检测' }, 409);
      // 写入前的硬拦截：系统盘、与系统盘同属一块物理磁盘的分区、工作台所在盘一律拒绝
      const guard = await guardDrive(cfg.drive);
      if (!guard.allowed) return json(res, { error: guard.reason, protected: true }, 403);
      const job = newJob(cfg);
      log(job, '写保护检查通过：' + guard.disk.model + '（磁盘 #' + guard.disk.index + '，非系统盘）');
      runJob(job);
      return json(res, { jobId: job.id });
    }
    if (p === '/api/status') {
      const j = jobs.get(u.searchParams.get('id'));
      if (!j) return json(res, { error: '任务不存在' }, 404);
      return json(res, { id: j.id, state: j.state, percent: j.percent, phase: j.phase,
        steps: j.steps, logs: j.logs.slice(-60), result: j.result, error: j.error,
        startedAt: j.startedAt });
    }
    if (p === '/api/report') {
      const j = jobs.get(u.searchParams.get('id'));
      if (!j || !j.result) return json(res, { error: '报告尚未生成' }, 404);
      const b = fs.readFileSync(j.result.reportFile);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(b);
    }
    if (p === '/api/voucher') {
      const j = jobs.get(u.searchParams.get('id'));
      if (!j || !j.result) return json(res, { error: '凭证尚未生成' }, 404);
      const f = j.result.voucherFile;
      const b = (f && fs.existsSync(f)) ? fs.readFileSync(f) : Buffer.from(buildVoucher(j.result), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(b);
    }
    if (p === '/api/open' && req.method === 'POST') {
      const cfg = await body(req);
      const exe = cfg.tool === 'cdm' ? CDM : CDI;
      const tool = cfg.tool === 'cdm' ? 'CrystalDiskMark' : 'CrystalDiskInfo';
      if (!fs.existsSync(exe)) return json(res, { error: '程序不存在' }, 404);
      const admin = await ensureAdmin();
      if (admin) {
        try { spawn(exe, [], { detached: true, stdio: 'ignore' }).unref(); }
        catch (e) { return json(res, { error: e.message }, 500); }
        return json(res, { ok: true, tool, elevated: true, message: tool + ' 已以管理员权限打开（继承工作台令牌）' });
      }
      // 普通权限：单独对这一个程序请求 UAC 提权，不必重启整个工作台
      const quoted = exe.replace(/'/g, "''");
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
        "Start-Process -FilePath '" + quoted + "' -Verb RunAs"],
        { windowsHide: true, timeout: 15000 }, (err) => {
          if (err) console.log('UAC 提权打开失败: ' + err.message);
        });
      return json(res, { ok: true, tool, elevated: false,
        message: '已请求 UAC 提权：请在弹窗点「是」，' + tool + ' 即会以管理员权限打开' });
    }
    if (p === '/api/elevate' && req.method === 'POST') {
      const admin = await ensureAdmin();
      if (admin) return json(res, { ok: false, message: '当前已是管理员权限，无需重启' });
      // 直接提权拉起 Node，命令行保持纯 ASCII，避开 PowerShell 5.1 的中文乱码
      const q = (s) => String(s).replace(/'/g, "''");
      const psCmd = "Start-Process -FilePath '" + q(process.execPath) +
        "' -ArgumentList 'server.js' -WorkingDirectory '" + q(ROOT) + "' -Verb RunAs";
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psCmd],
        { windowsHide: true, timeout: 15000 }, (err) => {
          if (err) console.log('UAC 提权重启失败: ' + err.message);
        });
      json(res, { ok: true, message: '已请求 UAC 提权：请在弹窗点「是」，管理员版工作台会自动打开；本服务即将关闭以释放端口。' });
      setTimeout(() => process.exit(0), 1500);
      return;
    }
    /* ---------- P2：术语 / 复查 / 打包 ---------- */
    if (p === '/api/glossary') return json(res, { items: F.GLOSSARY });

    if (p === '/api/history') {
      const groups = F.historySummary(F.collectHistory(REPORT_DIR));
      const key = u.searchParams.get('key');
      if (u.searchParams.get('page') === '1') {
        const g = (key && groups.find(x => x.key === key)) || groups[0];
        if (!g) return json(res, { error: '暂无历史检测记录' }, 404);
        return html(res, F.historyPage(g));
      }
      return json(res, { total: F.collectHistory(REPORT_DIR).length,
        groups: key ? groups.filter(x => x.key === key) : groups });
    }

    if (p === '/api/export') {
      const j = jobs.get(u.searchParams.get('id'));
      if (!j || !j.result) return json(res, { error: '报告尚未生成' }, 404);
      const zip = F.zipStore(F.exportFiles(j.result));
      res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Length': zip.length,
        'Content-Disposition': 'attachment; filename="SSD-Report-' + j.id + '.zip"', 'Cache-Control': 'no-store' });
      return res.end(zip);
    }

    /* ---------- 新增：二维码 / 盘贴标签 ---------- */
    if (p === '/api/qr') {
      const j = jobs.get(u.searchParams.get('id'));
      if (!j || !j.result) return json(res, { error: '报告尚未生成' }, 404);
      const mode = u.searchParams.get('mode') === 'full' ? 'full' : 'brief';
      const q = (j.result.augment && j.result.augment[mode === 'full' ? 'qrFull' : 'qrBrief']) ||
        F.qrFor(j.result, mode);
      if (u.searchParams.get('format') === 'svg') {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8',
          'Content-Disposition': 'attachment; filename="ssd-qr-' + mode + '-' + j.id + '.svg"' });
        return res.end(Buffer.from(q.svg, 'utf8'));
      }
      return json(res, q);
    }

    if (p === '/api/label') {
      const items = [];
      const id = u.searchParams.get('id'), bid = u.searchParams.get('batchId');
      const j = id ? jobs.get(id) : null;
      if (j && j.result) items.push(F.labelItem(j.result, 'brief'));
      const b = bid ? batches.get(bid) : null;
      if (b) for (const it of b.items) if (it.result) {
        items.push(F.labelItem(it.result, 'brief'));
      }
      if (u.searchParams.get('all') === '1' && !items.length) {
        for (const r of allResults().slice(-10)) items.push(F.labelItem(r, 'brief'));
      }
      if (!items.length) return json(res, { error: '暂无可生成标签的检测结果，请先完成一次检测' }, 404);
      return html(res, F.labelPage(items, 'SSD 盘贴二维码标签（共 ' + items.length + ' 张）'));
    }

    /* ---------- P1：批量检测 / 台账 ---------- */
    if (p === '/api/batch' && req.method === 'POST') {
      const b = await body(req);
      const busy = runningJob();
      if (busy) return json(res, { error: '已有检测任务在进行中（' + busy.cfg.drive + '），请等它跑完再开始', busyJob: busy.id }, 409);
      if (usbBusy) return json(res, { error: 'USB 链路复测进行中，请等它跑完再开始检测' }, 409);
      const drives = (Array.isArray(b.drives) ? b.drives : [])
        .map(x => String(x).trim().replace(/[:\\]/g, '').toUpperCase() + ':')
        .filter(x => /^[A-Z]:$/.test(x));
      const unique = Array.from(new Set(drives));
      if (!unique.length) return json(res, { error: '请至少选择一个待检测盘符' }, 400);
      if (unique.length > 8) return json(res, { error: '一次最多检测 8 块盘' }, 400);
      const id = crypto.randomBytes(4).toString('hex');
      const batch = { id, state: 'running', percent: 0, phase: '准备中', drives: unique,
        items: unique.map(d => ({ drive: d, state: 'pending' })), cfg: b.cfg || {},
        startedAt: new Date().toISOString() };
      batches.set(id, batch);
      pruneBatches();
      runBatch(batch).catch(e => { batch.state = 'failed'; batch.phase = '批次异常：' + e.message; });
      return json(res, { batchId: id, count: unique.length,
        note: '多盘按顺序逐个检测（避免争抢芯片组上行带宽）；CDI 一次导出全盘 SMART 并串行化，报告与二维码按任务 ID 隔离' });
    }
    if (p === '/api/batch/status') {
      const b = batches.get(u.searchParams.get('id'));
      if (!b) return json(res, { error: '批次不存在' }, 404);
      return json(res, { id: b.id, state: b.state, percent: b.percent, phase: b.phase, drives: b.drives,
        items: b.items.map(it => ({ drive: it.drive, state: it.state, jobId: it.jobId || '',
          error: it.error || '', summary: it.result && it.result.verdict ?
            { title: it.result.verdict.title, level: it.result.verdict.level,
              category: it.result.verdict.categoryLabel, model: (it.result.device || {}).model } : null })) });
    }
    if (p === '/api/ledger') {
      const bid = u.searchParams.get('batchId');
      const b = bid ? batches.get(bid) : null;
      const results = b ? b.items.filter(x => x.result).map(x => x.result) : allResults();
      const rows = results.map((r, i) => F.ledgerRow(r, i));
      if (u.searchParams.get('format') === 'csv') {
        const buf = Buffer.from(F.ledgerCsv(rows), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Length': buf.length,
          'Content-Disposition': 'attachment; filename="SSD-Ledger-' + (bid || 'all') + '.csv"' });
        return res.end(buf);
      }
      return html(res, F.ledgerHtml(rows, {
        batchId: bid || '',
        csvUrl: '/api/ledger?format=csv' + (bid ? '&batchId=' + bid : ''),
        labelsUrl: bid ? '/api/label?batchId=' + bid : '/api/label?all=1'
      }));
    }

    /* ---- USB 链路复测（第 6 页签）---- */
    if (p === '/api/usbspeed/history') {
      const rows = usbHistory();
      return json(res, { ok: true, rows, count: rows.length, csv: USB_HISTORY_CSV, baseline: USB_BASELINE,
        charts: {
          read: F.trendSvg(rows, 'unbufferedRead', '无缓冲读 MB/s', '#0f766e'),
          write: F.trendSvg(rows, 'normalWrite', '正常写 MB/s', '#b45309'),
          directWrite: F.trendSvg(rows, 'writeThrough', '直写 MB/s', '#64748b')
        } });
    }
    if (p === '/api/usbspeed' && req.method === 'POST') {
      const cfg = await body(req);
      const L = String(cfg.drive || '').replace(/[:\/\\]/g, '').toUpperCase().slice(0, 1);
      if (!/^[A-Z]$/.test(L)) return json(res, { error: '请选择有效盘符' }, 400);
      if (usbBusy) return json(res, { error: '已有 USB 链路复测在进行中，请等它跑完' }, 409);
      const busy = runningJob();
      if (busy) return json(res, { error: '已有检测任务在进行中（' + busy.cfg.drive + '），请等它跑完再开始', busyJob: busy.id }, 409);
      const guard = await guardDrive(L + ':');
      if (!guard.allowed) return json(res, { error: guard.reason, protected: true }, 403);
      // 链路复测只面向外接盘：系统盘 / 同物理盘分区在 ALLOW_SYSTEM_DRIVE 下仍不放行
      if (!guard.disk.usb || guard.disk.sysDiskFlag || LOCAL_LETTERS.has(L))
        return json(res, { error: L + ': 不是 USB 外接盘（或是系统盘 / 工作台所在盘），本页只复测 USB 链路', protected: true }, 403);
      const sizeMB = Math.min(2048, Math.max(128, Number(cfg.sizeMB) || 1024));
      usbBusy = true;
      try { return json(res, await runUsbSpeed(L, sizeMB)); }
      finally { usbBusy = false; }
    }

    if (p === '/api/shutdown' && req.method === 'POST') { json(res, { ok: true }); setTimeout(() => process.exit(0), 300); return; }
    json(res, { error: 'not found' }, 404);
  } catch (e) { json(res, { error: e.message }, 500); }
});
/* ---------- 一次性检测模式：不常驻服务，跑完即退出 ---------- */
const PS_USB_SCAN = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$global:ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
$usbDisks = @(Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } | ForEach-Object {
  [pscustomobject]@{ model = [string]$_.Model; loaded = [bool]$_.MediaLoaded; sizeGB = [math]::Round($_.Size/1GB,1); pnp = [string]$_.PNPDeviceID }
})
$boxes = @()
foreach ($b in @(Get-PnpDevice -PresentOnly -Class USB | Where-Object { $_.Service -eq 'USBSTOR' -or $_.FriendlyName -match 'Mass|Storage|大容量' })) {
  $props = Get-PnpDeviceProperty -InstanceId $b.InstanceId -ErrorAction SilentlyContinue
  $desc = [string](($props | Where-Object { $_.KeyName -eq 'DEVPKEY_Device_BusReportedDeviceDesc' }).Data)
  $par  = [string](($props | Where-Object { $_.KeyName -eq 'DEVPKEY_Device_Parent' }).Data)
  $loc  = [string](($props | Where-Object { $_.KeyName -eq 'DEVPKEY_Device_LocationInfo' }).Data)
  $pn = ''; $parentDesc = ''
  if ($par) {
    $pn = [string](Get-PnpDevice -InstanceId $par -ErrorAction SilentlyContinue).FriendlyName
    $pp = Get-PnpDeviceProperty -InstanceId $par -ErrorAction SilentlyContinue
    $parentDesc = [string](($pp | Where-Object { $_.KeyName -eq 'DEVPKEY_Device_BusReportedDeviceDesc' }).Data)
  }
  $boxes += [pscustomobject]@{ name = [string]$b.FriendlyName; desc = $desc; id = [string]$b.InstanceId; loc = $loc; parent = $pn; parentDesc = $parentDesc }
}
[pscustomobject]@{ usbDisks = $usbDisks; boxes = $boxes } | ConvertTo-Json -Depth 5 -Compress
`;

function buildDiagReport(scan) {
  const boxes = (scan && scan.boxes) || [], usbDisks = (scan && scan.usbDisks) || [];
  const t = new Date().toLocaleString('zh-CN', { hour12: false });
  const hub = boxes.find(b => /2\.0 HUB|USB2/i.test((b.parentDesc || '') + ' ' + (b.desc || '')));
  const boxRows = boxes.length ? boxes.map(b =>
    '<tr><td>' + esc(b.name) + '</td><td>' + esc(b.desc || '—') + '</td><td>' + esc(b.loc || '—') +
    '</td><td>' + esc(b.parent || '—') + ' / ' + esc(b.parentDesc || '—') + '</td></tr>').join('')
    : '<tr><td colspan="4">未检测到 USB 大容量存储设备</td></tr>';
  const diskRows = usbDisks.length ? usbDisks.map(d =>
    '<tr><td>' + esc(d.model) + '</td><td>' + (d.loaded ? '已加载' : '<b>未加载（无介质）</b>') +
    '</td><td>' + d.sizeGB + ' GB</td><td>' + esc(d.pnp) + '</td></tr>').join('')
    : '<tr><td colspan="4">未检测到 USB 磁盘设备</td></tr>';
  const steps = [
    ['1', '断电后重新插拔盒内 SSD', '免工具滑盖盒最常见：SATA 口没插到底、卡扣没扣紧。拔下 USB 与电源，重装一次盘再插。'],
    ['2', '确认盘的接口协议', 'RTL9201 是 USB 3.0 → SATA III 桥接，只认 2.5 吋 SATA SSD/HDD 或 M.2 SATA（B-Key / B&M Key）。若装的是 M.2 NVMe（M-Key），这个盒子物理上不认，需换 RTL9210 / JMS583 双协议盒。'],
    ['3', '换到主板后面板 USB 3.0 直连口', (hub ? '当前经过自报「' + esc(hub.parentDesc || 'USB2.0 HUB') + '」的集线器，' : '当前链路上有集线器，') + '速率被锁在 480Mbps（约 40 MB/s）。先直连排除接口干扰。'],
    ['4', '换一根 USB 3.0 数据线', '认准 9 芯与 SS 标；很多充电线只有 4 芯，能枚举设备但带不动盘。'],
    ['5', '设备管理器里卸载后重扫', '卸载「Realtek RTL9201 USB Device」→ 菜单「操作 → 扫描检测硬件改动」，或直接重启电脑。'],
    ['6', '交叉验证区分盘 / 盒', '把盘接主板 SATA3 口，或换一个已知正常的盒子试。能认到容量 = 原盒子问题；仍认不到 = 盘或供电问题。'],
    ['7', '就绪后运行一键检测', '磁盘管理里出现容量并分配盘符，即可双击「一键检测.cmd」自动出正式报告。']
  ];
  return '<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="UTF-8"><title>USB 固态硬盘检测 · 未就绪诊断报告</title>' +
    '<style>body{font:14px/1.7 "Microsoft YaHei","Segoe UI",sans-serif;color:#1f2937;max-width:900px;margin:0 auto;padding:28px}' +
    'h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:22px 0 8px;border-bottom:2px solid #0f766e;padding-bottom:5px}' +
    '.m{color:#6b7280;font-size:13px}.box{border:1px solid #fcd34d;background:#fef3c7;color:#92400e;border-radius:10px;padding:14px 16px;margin:16px 0;font-weight:700;font-size:15px}' +
    '.box small{display:block;font-weight:400;font-size:12.5px;margin-top:5px}.ok{background:#e8f6ec;border-color:#86efac;color:#15803d}' +
    'table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}th,td{border:1px solid #e5e7eb;padding:7px 9px;text-align:left;vertical-align:top}th{background:#f9fafb;color:#6b7280}' +
    'ol{padding-left:20px}li{margin-bottom:9px}code{background:#f3f4f6;padding:1px 5px;border-radius:4px}' +
    '@media print{body{font-size:12px}@page{size:A4;margin:14mm}h2{break-after:avoid}}</style></head><body>' +
    '<h1>USB 固态硬盘检测 · 未就绪诊断报告</h1><p class="m">生成时间：' + esc(t) + ' ｜ 主机：本机 ｜ 方式：只读扫描，未对任何磁盘写入数据</p>' +
    '<div class="box">⚠ 硬盘盒已连接，但盒内未检测到硬盘介质，本次无法进行速度 / 健康 / 容量检测' +
    '<small>系统只枚举到桥接芯片（Realtek RTL9201），磁盘容量为 0 GB、无分区、无盘符、MediaLoaded=False。为避免误判与无效写入，检测流程已主动中止。</small></div>' +
    '<h2>一、设备识别结果</h2><table><tr><th>USB 磁盘设备</th><th>介质状态</th><th>容量</th><th>设备实例</th></tr>' + diskRows + '</table>' +
    '<h2>二、USB 链路证据</h2><table><tr><th>设备</th><th>自报描述</th><th>位置</th><th>上级设备 / 自报描述</th></tr>' + boxRows + '</table>' +
    '<p class="m">注：经 USB 2.0 集线器时 Windows 仍可能显示 UASP / USB 3.0 驱动名，须以设备链自报描述为准。</p>' +
    '<h2>三、硬盘盒规格（依据公开资料）</h2><table>' +
    '<tr><th>项目</th><th>参数</th></tr><tr><td>桥接芯片</td><td>Realtek RTL9201（VID 0BDA / PID 9201）</td></tr>' +
    '<tr><td>主机接口</td><td>USB 3.0 5Gbps（理论上限约 400–450 MB/s）</td></tr>' +
    '<tr><td>盘端接口</td><td><b>SATA III 6Gbps 专用</b>，支持 2.5 吋 SATA SSD/HDD、M.2 SATA；<b>不支持 NVMe（M-Key）</b></td></tr>' +
    '<tr><td>协议</td><td>支持 UASP；支持 SMART / SAT 透传（可读取通电时间、写入量、寿命）</td></tr></table>' +
    '<h2>四、排查步骤（按发生概率排序）</h2><ol>' + steps.map(s => '<li><b>' + esc(s[1]) + '</b><br>' + s[2] + '</li>').join('') + '</ol>' +
    '<h2>五、判定说明</h2><p>若硬盘被正确识别，即使未初始化、未分区、未分配盘符，Windows 也会报出容量并出现在磁盘列表中。' +
    '当前 <code>MediaLoaded=False</code> + <code>Size=0</code> 属于「桥接芯片在线、盘未上线」，因此不是分区或格式化问题，也不是检测软件故障。</p>' +
    '<p class="m">本报告由本地工作台一次性检测模式生成，全程只读；未产生任何测试文件、未修改盘上数据。</p></body></html>';
}

async function runOnce() {
  const args = process.argv.slice(2);
  const arg = (k, def) => { const i = args.indexOf(k); return i >= 0 && args[i + 1] ? args[i + 1] : def; };
  const optDrive = String(arg('--drive', '')).replace(/[:\\]/g, '').toUpperCase();
  const sizeMB = Number(arg('--size', 256)), seconds = Number(arg('--seconds', 3)), nominalGB = Number(arg('--nominal', 0));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;
  const J = async (p, o) => {
    o = o || {};
    o.headers = Object.assign({ 'X-WB-Client': '1' }, o.headers || {});
    const r = await fetch(base + p, o);
    if (!r.ok) throw new Error(p + ' HTTP ' + r.status);
    return r.json();
  };
  const POST = (p, b) => J(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
  console.log('=== SSD 一次性检测（跑完自动退出，不留后台服务）===');
  try {
    const env = await J('/api/disks?refresh=1');
    const sysL = String(env.sysDrive || SYS_LETTER).toUpperCase();
    const list = [];
    for (const d of (env.disks || [])) for (const v of (d.volumes || [])) {
      const L = String(v.letter).toUpperCase();
      const blocked = !!(v.protected || d.protected || L === sysL);
      const pr = blocked ? 0 : (d.usb ? 90 : (d.media === 'SSD' ? 70 : 50));
      list.push({ letter: L, usb: !!d.usb, model: d.model, sizeGB: d.sizeGB, media: d.media,
        sys: blocked, protected: blocked, pr });
    }
    list.sort((a, b) => b.pr - a.pr);
    const pick = optDrive ? list.find(x => x.letter === optDrive) : (list[0] || null);
    if (!ALLOW_SYSTEM_DRIVE && pick && pick.protected) {
      console.log('已拦截：' + pick.letter + ': 是系统盘 / 与系统盘同属一块物理磁盘，禁止写入测试文件。');
      console.log('本次未创建任何测试文件。请指定待检测的盘：node server.js --once --drive F');
      return;
    }
    if (!ALLOW_SYSTEM_DRIVE && !optDrive && pick && pick.sys) {
      console.log('只发现系统盘，为避免误测已中止。请显式指定：node server.js --once --drive F');
      return;
    }
    if (!pick) {
      console.log('未找到可检测的外接磁盘，转为只读诊断…');
      const scan = (await ps(PS_USB_SCAN)) || { usbDisks: [], boxes: [] };
      const name = 'USB硬盘未就绪诊断-' + ts();
      const html = buildDiagReport(scan);
      fs.writeFileSync(path.join(REPORT_DIR, name + '.html'), html, 'utf8');
      fs.writeFileSync(path.join(REPORT_DIR, name + '.json'), JSON.stringify(scan, null, 2), 'utf8');
      console.log('\n结论：硬盘盒在线，但盒内无介质 / 盘未上线 → 本次未做任何读写测试');
      (scan.usbDisks || []).forEach(d => console.log('  设备：' + d.model + ' | 介质=' + (d.loaded ? '已加载' : '未加载') + ' | 容量=' + d.sizeGB + ' GB'));
      (scan.boxes || []).forEach(b => console.log('  链路：' + b.name + ' [' + (b.desc || '') + '] → ' + (b.parent || '') + ' [' + (b.parentDesc || '') + ']'));
      console.log('\n诊断报告：' + path.join(REPORT_DIR, name + '.html'));
      console.log('请按报告第四节排查，盘就绪后再运行本脚本。');
      return;
    }
    console.log('目标：' + pick.letter + ': ' + pick.model + ' / ' + pick.sizeGB + ' GB' + (pick.usb ? '（USB 外接）' : '（内置盘）'));
    const pre = await POST('/api/precheck', { drive: pick.letter + ':' });
    if (!pre.found || !pre.writable || !pre.allowed) { console.log('预检失败：' + (pre.reason || pre.message)); return; }
    console.log('预检通过（只读，尚未写入）');
    const run = await POST('/api/run', { drive: pick.letter + ':', sizeMB, seconds, nominalGB, verify: true });
    let st = null, last = -1;
    for (let i = 0; i < 240; i++) {
      st = await J('/api/status?id=' + run.jobId);
      if (st.percent !== last) { process.stdout.write('\r  进度 ' + st.percent + '%  ' + st.phase + '                                        \r'); last = st.percent; }
      if (st.state === 'done' || st.state === 'failed') break;
      await new Promise(r => setTimeout(r, 400));
    }
    console.log('\n');
    if (!st || st.state !== 'done' || !st.result) { console.log('检测未完成：' + (st && (st.error || st.state))); return; }
    const r = st.result;
    console.log('===== 检测结果 =====');
    console.log('设备   ：' + r.device.model + ' | ' + r.device.bus + ' | ' + r.device.sizeGB + ' GB');
    console.log('容量   ：' + (r.capacity ? r.capacity.actualGB + ' / ' + (r.capacity.nominalGB || '未填') + ' GB' : '—'));
    console.log('顺序读 ：' + (r.bench.read && r.bench.read.readMBs ? r.bench.read.readMBs + ' MB/s' : '未取得'));
    console.log('顺序写 ：' + (r.bench.write && r.bench.write.writeMBs ? r.bench.write.writeMBs + ' MB/s' : '未取得'));
    console.log('校验   ：' + (r.verify ? (r.verify.ok ? '通过，坏块 ' + r.verify.badBlocks : '异常 ' + JSON.stringify(r.verify)) : '—'));
    console.log('SMART  ：' + (r.cdi && r.cdi.ok ? '已导出' : '未读到（需管理员 + 盒子透传）'));
    console.log('链路   ：' + (r.link && r.link.title ? r.link.title : '—'));
    console.log('结论   ：' + r.verdict.title);
    (r.verdict.actions || []).slice(0, 5).forEach((a, i) => console.log('  ' + (i + 1) + '. ' + a));
    console.log('\n正式报告：' + path.resolve(r.reportFile));
  } catch (e) {
    console.log('检测出错：' + e.message);
  } finally {
    server.close();
    setTimeout(() => process.exit(0), 200);
  }
}

/* 构建自检：只检查路径与文件，不监听端口、不启动服务、不碰任何磁盘数据 */
if (process.argv.includes('--selftest')) {
  const info = {
    root: ROOT, toolsDir: TOOLS, reportDir: REPORT_DIR, port: PORT, node: process.version,
    toolFiles: { cdi: fs.existsSync(CDI), cdm: fs.existsSync(CDM), diskspd: fs.existsSync(DISKSPD) },
    index: fs.existsSync(path.join(ROOT, 'index.html')),
    sysDrive: SYS_LETTER, protected: (ALLOW_SYSTEM_DRIVE ? [] : Array.from(LOCAL_LETTERS)),
    features: { writeGuard: typeof guardDrive === 'function', threeTier: typeof FRESH_LIMIT === 'object',
      autoNominal: typeof guessNominal === 'function', voucher: typeof buildVoucher === 'function',
      qr: typeof F.qrSvg === 'function', zip: typeof F.zipStore === 'function',
      ledger: typeof F.ledgerHtml === 'function', history: typeof F.collectHistory === 'function',
      batch: typeof runBatch === 'function', smartTable: typeof F.smartRows === 'function',
      bench4k: typeof F.run4K === 'function', sustained: typeof F.runSustained === 'function',
      tray: typeof F.trayScript === 'function', glossary: F.GLOSSARY.length > 0,
      modules: fs.existsSync(path.join(ROOT, 'features.js')) && fs.existsSync(path.join(ROOT, 'qrcode.js')) },
    reportWritable: (() => { try { fs.accessSync(REPORT_DIR, fs.constants.W_OK); return true; } catch (e) { return false; } })()
  };
  console.log(JSON.stringify(info, null, 2));
  const ok = info.toolFiles.cdi && info.toolFiles.cdm && info.toolFiles.diskspd && info.index &&
    info.reportWritable && Object.values(info.features).every(Boolean);
  console.log(ok ? 'SELFTEST: PASS' : 'SELFTEST: FAIL');
  process.exit(ok ? 0 : 1);
}

/* ---------- 启动清扫：只清理本程序命名空间里的残留测试文件 ----------
   进程被强杀时 finally 不会执行，_ssd_wb_*.tmp 会留在目标盘上；启动时按上一次记录的清单删除，
   不去遍历所有盘符（网络盘 / 已拔出的盘会让启动变慢），也不碰清单之外的任何文件。 */
const TMP_STATE = path.join(ROOT, '_ssd_wb_temps.json');
const activeTemps = new Set();
function saveTemps() {
  try {
    if (activeTemps.size) fs.writeFileSync(TMP_STATE, JSON.stringify(Array.from(activeTemps)), 'utf8');
    else { try { fs.unlinkSync(TMP_STATE); } catch (e) {} }
  } catch (e) { /* 记录失败不影响检测本身 */ }
}
function sweepStaleTemp() {
  let list = [];
  try { list = JSON.parse(fs.readFileSync(TMP_STATE, 'utf8')); } catch (e) { return 0; }
  let n = 0;
  for (const f of (Array.isArray(list) ? list : [])) {
    // 只删「盘符:\...\_ssd_wb_*tmp」，清单被改动也删不到别的东西
    if (typeof f !== 'string' || !/^[A-Za-z]:\\.*_ssd_wb_[0-9a-f]{8}_.*\.tmp$/i.test(f)) continue;
    try { fs.unlinkSync(f); n++; } catch (e) {}
  }
  try { fs.unlinkSync(TMP_STATE); } catch (e) {}
  return n;
}

function main() {
  if (process.argv.includes('--once')) {
    runOnce();
    return;
  }
  {
    const swept = sweepStaleTemp();
    if (swept) console.log('已清理上次残留的测试文件 ' + swept + ' 个');
  }
  let listenRetry = 0, announced = false;
  // 提权重启时旧服务稍后才退出，新进程重试等待端口释放
  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE' && listenRetry++ < 20) setTimeout(() => server.listen(PORT, '127.0.0.1'), 500);
    else { console.error('端口监听失败: ' + e.message); process.exit(1); }
  });
  server.on('listening', () => {
    if (announced) return; announced = true;
    console.log('SSD 检测工作台已启动: http://127.0.0.1:' + PORT);
    console.log('工具目录: ' + TOOLS);
    console.log('按 Ctrl+C 停止服务');
    ensureAdmin().then(a => console.log('当前权限: ' + (a ? '管理员（可完整读取 SMART）' : '普通用户（SMART 受限，建议提权）')));
    // 托盘图标（P2）：通知区域显示「运行中」，可双击打开、右键退出；实例令牌变化或服务关闭后自退
    if (process.platform === 'win32' && process.env.SSD_WB_TRAY !== '0' && !process.argv.includes('--once')) {
      try {
        const enc = Buffer.from(F.trayScript(PORT, REPORT_DIR), 'utf16le').toString('base64');
        spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Sta', '-WindowStyle', 'Hidden',
          '-EncodedCommand', enc], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
        console.log('托盘图标已启动（通知区域，右键可打开界面 / 退出服务）');
      } catch (e) { console.log('托盘启动失败（不影响检测）：' + e.message); }
    }
    if (process.env.SSD_WB_OPEN !== '0') {
      // 经 explorer(shell) 打开默认浏览器：即使本进程以管理员运行，浏览器也保持普通完整性级别
      try { spawn('explorer.exe', ['http://127.0.0.1:' + PORT],
        { detached: true, stdio: 'ignore', windowsHide: true }).unref(); } catch (e) {}
    }
  });
  server.listen(PORT, '127.0.0.1');
  // 后台预热链路缓存：外接盘优先，用户打开界面时结果通常已就绪
  setTimeout(async () => {
    try {
      const env = await ps(PS_DISKS);
      const list = [];
      for (const d of (env && env.disks) || []) for (const v of (d.volumes || [])) {
        list.push({ letter: String(v.letter).toUpperCase(), usb: !!d.usb });
      }
      list.sort((a, b) => Number(b.usb) - Number(a.usb));
      for (const x of list.slice(0, 2)) await linkInfo(x.letter);
    } catch (e) { /* 预热失败不影响主流程 */ }
  }, 1200);
}

if (require.main === module) main();
else module.exports = {
  judge, parseCDI, parseSmartAttrs, guessNominal, blockPattern, verifyData,
  buildReport, buildVoucher, guardRequest, SEC_HEADERS, FRESH_LIMIT, LIFE_DEFECT_PCT,
  usbHistory, USB_BASELINE, sweepStaleTemp, pruneJobs, runningJob
};
