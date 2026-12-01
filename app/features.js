'use strict';
/* SSD 验货工作台 · P1 / P2 / 二维码 功能模块（零 npm 依赖，全部离线）
   P1: SMART 明细表、分档写入校验、4K 随机 + 持续写入(近缓外)、批量台账
   P2: 按序列号复查、托盘图标、报告 zip 打包、新手术语
   新增: 检测结果二维码 + 可剪贴的 A4 标签打印页
   依赖: 同目录 qrcode.js（Kazuhiko Arase, MIT） */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const qrlib = require('./qrcode.js');
qrlib.stringToBytes = (s) => Array.from(Buffer.from(s, 'utf8'));

const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmt = (x, unit) => (x === null || x === undefined || x === '' ? '—' : x + (unit || ''));
const cap = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

/* ==================== 1. 二维码 ==================== */
/* 手机扫码器对无 ECI 的中文二维码多按 ISO-8859-1 解码；前置 UTF-8 BOM 可显著提高
   微信 / 系统相机 / ZXing 的中文识别率。文本一律自包含，不依赖任何服务器或网络。 */
function qrEncode(text, ecl) {
  const q = qrlib(0, ecl || 'M');
  q.addData(String(text), 'Byte');
  q.make();
  return q;
}
function qrSvg(text, opts) {
  const o = opts || {};
  const q = qrEncode(text, o.ecl || 'M');
  const n = q.getModuleCount();
  const scale = o.scale || 4, margin = o.margin === undefined ? 4 : o.margin;
  const size = (n + margin * 2) * scale;
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
    if (q.isDark(r, c)) d += 'M' + (c + margin) * scale + ' ' + (r + margin) * scale +
      'h' + scale + 'v' + scale + 'h-' + scale + 'z';
  }
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' + size + '" height="' + size +
    '" viewBox="0 0 ' + size + ' ' + size + '" shape-rendering="crispEdges" role="img" ' +
    'aria-label="SSD 验货结果二维码"><rect width="' + size + '" height="' + size +
    '" fill="#ffffff"/><path d="' + d + '" fill="#000000"/></svg>';
  return { svg, modules: n, version: Math.round((n - 17) / 4), bytes: Buffer.byteLength(text, 'utf8') };
}
/* 两档内容：brief 贴小标签（模块少、好扫），full 信息更全（模块多，建议 ≥30mm 打印） */
function qrText(d, mode) {
  const v = d.verdict || {}, e = v.evidence || {}, dev = d.device || {}, c = d.capacity || {}, b = d.bench || {};
  const clean = (s) => String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  const L = [];
  // 简洁版要贴小标签，逐字压缩：中文 3 字节/字，少 40 字节就能少一档版本、模块更疏、更好扫
  L.push('【SSD验货标签】');
  L.push('型号 ' + cap(clean(e.model || dev.model) || '未知', 40));
  L.push('结论 ' + (v.categoryLabel || '需复核') + '｜盘体' +
    ((v.tiers && v.tiers[0] && v.tiers[0].value) || '—'));
  L.push('容量 ' + fmt(c.actualGB, '') + '/' + fmt(c.nominalGB, 'GB') +
    (c.ratio ? '(' + (c.ratio * 100).toFixed(1) + '%)' : ''));
  L.push('健康 ' + clean(e.health || '未读到').replace(/\s/g, '') + ' 寿命' + fmt(e.life, '%') + ' 温度' + fmt(e.temp, 'C'));
  L.push('通电 ' + fmt(e.hours, 'h') + '/' + fmt(e.count, '次') + ' 写入' + fmt(e.writes, 'GB'));
  L.push('读/写 ' + fmt(e.read, '') + '/' + fmt(e.write, '') + ' MB/s');
  L.push('校验 ' + (e.verify ? (e.verify.ok ? '通过 坏块0' : '未通过') : '未执行'));
  L.push('SN ' + cap(clean(e.serial) || '未读到', 22));
  L.push('检测 ' + clean(e.time || '—').replace(/\s/g, ' ').slice(0, 15));
  if (mode === 'full') {
    L.push('4K随机读 ' + (b.randRead && !b.randRead.error ? b.randRead.iops + ' IOPS / ' + b.randRead.mbs + ' MB/s' : '未测'));
    L.push('4K随机写 ' + (b.randWrite && !b.randWrite.error ? b.randWrite.iops + ' IOPS / ' + b.randWrite.mbs + ' MB/s' : '未测'));
    const sw = b.sustained;
    L.push('持续写(近缓外) ' + (sw && !sw.error ? sw.firstMBs + '→' + sw.lastMBs + ' MB/s，掉速' + sw.dropPct + '%' : '未测'));
    L.push('校验档位 ' + ((d.cfg && d.cfg.verifyLevel) || '64') + ' · 接口 ' + (dev.bus || '—') +
      (dev.usb ? '(USB)' : '(直连)') + ' · 盘符 ' + (e.drive || '—'));
    L.push('固件 ' + cap(clean(e.firmware) || '—', 20));
    L.push('报告 ' + (e.reportFile ? cap(path.basename(e.reportFile), 46) : '—'));
    L.push('本机离线生成·数据未上传·数值来自硬盘 SMART');
  }
  // BOM 经 UTF-8 编码为 EF BB BF，帮助扫码器判定中文编码
  return '\uFEFF' + L.join('\n');
}
function qrFor(d, mode) {
  const text = qrText(d, mode);
  const r = qrSvg(text, { ecl: 'M', scale: 4, margin: 4 });
  return { mode: mode || 'brief', text, svg: r.svg, modules: r.modules, version: r.version, bytes: r.bytes };
}

/* ==================== 2. A4 标签打印页 ==================== */
/* 一页 A4 = 2 列 × 5 行小标签，打印后沿线剪下贴到盘体。二维码旁同时印人眼可读摘要，
   即使扫码器不认中文，关键数据仍能直接看。 */
function labelPage(items, title) {
  const cards = (items || []).map((it) => {
    const lines = (it.lines || []).map(x => '<div>' + esc(x) + '</div>').join('');
    return '<div class="label"><div class="qr">' + (it.svg || '') + '</div>' +
      '<div class="txt"><div class="tt">' + esc(it.model || '未知型号') + '</div>' +
      '<div class="cc ' + esc(it.level || 'idle') + '">' + esc(it.verdict || '—') + '</div>' +
      lines + '<div class="sn">SN ' + esc(it.serial || '未读到') + ' · ' + esc(it.date || '') + '</div>' +
      '</div></div>';
  }).join('');
  const css = '@page{size:A4;margin:8mm}*{box-sizing:border-box}' +
    'body{font:11px/1.4 "Microsoft YaHei","SimSun",sans-serif;color:#111;margin:0}' +
    'h1{font-size:14px;text-align:center;margin:0 0 2mm}' +
    '.sub{text-align:center;font-size:9.5px;color:#555;margin:0 0 3mm}' +
    '.sheet{display:grid;grid-template-columns:1fr 1fr;gap:2mm}' +
    '.label{height:44mm;border:1px dashed #94a3b8;border-radius:2mm;padding:2mm;display:flex;gap:2mm;page-break-inside:avoid}' +
    '.qr{width:27mm;height:27mm;flex:none;align-self:center}' +
    '.qr svg{width:27mm;height:27mm;display:block}' +
    '.txt{flex:1;min-width:0;overflow:hidden;font-size:8.6px;line-height:1.42}' +
    '.tt{font-weight:700;font-size:9.6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:1mm}' +
    '.cc{display:inline-block;padding:0 4px;border-radius:3px;font-weight:700;margin-bottom:1mm}' +
    '.cc.ok{background:#e8f6ec;color:#15803d}.cc.warn{background:#fef3c7;color:#b45309}' +
    '.cc.bad{background:#fee2e2;color:#b91c1c}.cc.idle{background:#f1f5f9;color:#475569}' +
    '.sn{font-size:8px;color:#475569;margin-top:1mm;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}' +
    '.tip{font-size:9.5px;color:#475569;margin:3mm 0 0;text-align:center}' +
    '.noprint{text-align:center;margin:4mm 0 0}.noprint button{font:12px "Microsoft YaHei";padding:5px 14px;cursor:pointer}' +
    '@media print{.noprint{display:none}}';
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>' + esc(title || 'SSD 验货标签') +
    '</title><style>' + css + '</style></head><body>' +
    '<h1>' + esc(title || 'SSD 验货标签 · 一页 A4') + '</h1>' +
    '<p class="sub">扫码看该盘检测结果 · 本机离线生成 · 数据未上传</p>' +
    '<div class="sheet">' + (cards || '<p>暂无可生成标签的检测结果。</p>') + '</div>' +
    '<p class="tip"><b>扫码软件：首选支付宝「扫一扫」或手机自带相机（iPhone 相机 / 安卓相机、Google 智能镜头），可直接显示全文；' +
    '微信会提示「暂不支持展示二维码中的文本内容」，点页面上的「复制文本内容」再粘贴到聊天框即可查看。</b><br>' +
    '打印建议：100% 原尺寸、黑白激光打印、沿虚线剪下贴于盘体标签面（勿遮挡散热片与接口）。' +
    '二维码内容为自包含文本，无需联网；简要数据同时印在右侧，扫码失败也能人工核对。</p>' +
    '<div class="noprint"><button onclick="window.print()">打印标签 / 另存 PDF</button>' +
    '<button onclick="window.close()">关闭</button></div></body></html>';
}
function labelItem(d, mode) {
  const v = d.verdict || {}, e = v.evidence || {}, c = d.capacity || {};
  const brief = qrFor(d, mode || 'brief');
  return {
    svg: brief.svg, model: e.model || (d.device && d.device.model) || '未知型号',
    verdict: v.categoryLabel || '需复核', level: v.level || 'idle',
    serial: e.serial || '未读到', date: (e.time || '').slice(0, 16),
    lines: [
      '容量 ' + fmt(c.actualGB, 'GB') + ' / 标称 ' + fmt(c.nominalGB, 'GB'),
      '健康 ' + (e.health || '—') + ' · 寿命 ' + fmt(e.life, '%'),
      '通电 ' + fmt(e.hours, 'h') + ' / ' + fmt(e.count, '次'),
      '写入 ' + fmt(e.writes, 'GB') + ' · 读/写 ' + fmt(e.read, '') + '/' + fmt(e.write, ''),
      '校验 ' + (e.verify ? (e.verify.ok ? '通过' : '未通过') : '未执行')
    ]
  };
}

/* ==================== 3. SMART 明细表 ==================== */
const SMART_META = {
  '05': { label: '重映射扇区', note: '出现坏扇区后被备用区替换；>0 表示盘体已有物理缺陷' },
  '09': { label: '通电时间', note: '硬盘累计开机小时数；全新盘通常为个位数到几十小时' },
  '0C': { label: '通电次数', note: '累计开机次数；与通电时间一起判断是否上过机' },
  'C0': { label: '异常断电', note: '非正常掉电次数；偶发无害，数值大说明使用环境不稳' },
  'C2': { label: '温度', note: '当前 / 历史温度；持续 ≥70℃ 需改善散热' },
  'C4': { label: '重映射事件', note: '尝试重映射的总次数；>0 需关注' },
  'C5': { label: '待处理扇区', note: '疑似不稳定扇区，等待下次写入确认；>0 属危险信号' },
  'C6': { label: '不可校正扇区', note: '无法纠正的扇区；>0 会丢数据，建议立即停用' },
  'A1': { label: '有效备用块', note: 'SSD 剩余备用闪存块数量' },
  'A4': { label: '擦除计数总计', note: '闪存累计擦除次数' },
  'A9': { label: '剩余寿命', note: '厂商估算的剩余寿命百分比' },
  'B1': { label: '磨损程度', note: '闪存磨损指标' },
  'E7': { label: 'SSD 剩余寿命', note: '部分主控用此 ID 表示寿命百分比' },
  'E9': { label: '介质磨损', note: '闪存介质磨损累计' },
  'F1': { label: '主机写入(LBA)', note: '主机累计写入量，判断新旧的核心证据' },
  'F2': { label: '主机读取(LBA)', note: '主机累计读取量' },
  'F5': { label: '闪存写入扇区', note: '实际写入闪存的量，可算写放大' }
};
function smartRows(attrs) {
  return (attrs || []).map((a) => {
    let level = 'idle', note = SMART_META[a.id] ? SMART_META[a.id].note : '';
    if (['05', 'C4', 'C5', 'C6'].indexOf(a.id) >= 0 && a.dec > 0) level = 'bad';
    else if ((a.id === 'A9' || a.id === 'E7') && a.dec > 0 && a.dec < 90) level = 'bad';
    else if ((a.id === 'A9' || a.id === 'E7') && a.dec > 0 && a.dec < 100) level = 'warn';
    else if (a.id === '09' && a.dec > 100) level = 'warn';
    else if (a.id === '0C' && a.dec > 100) level = 'warn';
    else if (a.id === 'C0' && a.dec > 50) level = 'warn';
    else if (a.id === 'C2' && a.dec >= 70) level = 'warn';
    return Object.assign({}, a, {
      label: (SMART_META[a.id] && SMART_META[a.id].label) || a.label,
      level, note: level === 'bad' ? '⚠ ' + note : level === 'warn' ? '△ ' + note : note
    });
  });
}
function smartTableHtml(rows, compact) {
  if (!rows || !rows.length) return '<p class="m">未读取到 SMART 明细属性（需管理员权限 + 桥接芯片透传）。</p>';
  return '<table class="sm"><tr><th style="width:6%">ID</th><th style="width:19%">属性</th>' +
    '<th style="width:15%">当前/最差</th><th style="width:20%">原始值</th><th style="width:12%">十进制</th>' +
    (compact ? '' : '<th>说明</th>') + '</tr>' +
    rows.map(a => '<tr class="' + a.level + '"><td>' + esc(a.id) + '</td><td>' + esc(a.name || a.label) +
      '</td><td>' + esc(a.cur || '—') + '</td><td><code>' + esc(a.raw) + '</code></td><td>' + a.dec + '</td>' +
      (compact ? '' : '<td>' + esc(a.label) + '：' + esc(a.note) + '</td>') + '</tr>').join('') +
    '</table>';
}

/* ==================== 4. 4K 随机 / 持续写入（近缓外） ==================== */
function parseSpd(out, block) {
  const i = out.indexOf('<Results>');
  const x = i >= 0 ? out.slice(i) : out;
  const rb = Number((x.match(/<ReadBytes>(\d+)<\/ReadBytes>/) || [])[1] || 0);
  const wb = Number((x.match(/<WriteBytes>(\d+)<\/WriteBytes>/) || [])[1] || 0);
  const t = Number((x.match(/<TestTimeSeconds>([\d.]+)<\/TestTimeSeconds>/) || [])[1] || 0);
  if (!t) return { error: '未解析到 4K 测试结果' };
  const bytes = rb + wb;
  return { iops: Math.round(bytes / (block || 4096) / t), mbs: +(bytes / t / 1e6).toFixed(2),
    readMBs: +(rb / t / 1e6).toFixed(2), writeMBs: +(wb / t / 1e6).toFixed(2), seconds: t };
}
function run4K(exe, file, seconds, writeRatio, onTick) {
  return new Promise((resolve) => {
    const args = ['-c256M', '-d' + seconds, '-b4K', '-r', '-o32', '-t4', '-W0', '-Sh',
      '-w' + writeRatio, '-Rxml', file];
    let out = '', child, timer;
    try { child = spawn(exe, args, { windowsHide: true }); }
    catch (e) { return resolve({ error: e.message }); }
    timer = setInterval(onTick, 250);
    child.stdout.on('data', d => { out += d.toString('utf8'); });
    child.stderr.on('data', d => { out += d.toString('utf8'); });
    child.on('error', e => { clearInterval(timer); resolve({ error: e.message }); });
    child.on('close', () => { clearInterval(timer); resolve(parseSpd(out, 4096)); });
  });
}
/* 持续分块写入：每写完一个 chunk 强制 flush 并计时，得到分段速度曲线。
   说明：Node 无法像 DiskSpd -Sh 那样彻底禁用系统写缓存，这里用 sync() 近似，
   用于观察「写满 SLC 缓存后的掉速趋势」，报告中标注为「近缓外」，不冒充严格的缓外测速。 */
async function runSustained(file, totalMB, onTick, chunkMB) {
  const CH = 4 * 1024 * 1024, chunk = (chunkMB || 128) * 1024 * 1024;
  const pattern = crypto.randomBytes(CH);
  const segments = [];
  const t0 = Date.now();
  let written = 0, segStart = t0, segBytes = 0;
  try {
    const h = await fs.promises.open(file, 'w');
    try {
      while (written < totalMB * 1024 * 1024) {
        await h.write(pattern, 0, CH, written);
        written += CH; segBytes += CH;
        if (segBytes >= chunk) {
          // 必须先 flush 再计时：否则测到的是内存页缓存的假速度（可达数千 MB/s）
          await h.sync();
          const dt = (Date.now() - segStart) / 1000;
          segments.push({ toMB: Math.round(written / 1024 / 1024), mbs: +(segBytes / dt / 1e6).toFixed(1) });
          segStart = Date.now(); segBytes = 0;
        }
        if (onTick && (written / CH) % 64 === 0) onTick(written / 1024 / 1024, totalMB);
        if ((written / CH) % 32 === 0) await new Promise(r => setImmediate(r));
      }
      await h.sync();
      if (segBytes > 0) {
        await h.sync();
        const dt = (Date.now() - segStart) / 1000;
        segments.push({ toMB: Math.round(written / 1024 / 1024), mbs: +(segBytes / dt / 1e6).toFixed(1) });
      }
    } finally { await h.close(); }
    const first = segments.length ? segments[0].mbs : null;
    const last = segments.length ? segments[segments.length - 1].mbs : null;
    return { totalMB: Math.round(written / 1024 / 1024), segments, firstMBs: first, lastMBs: last,
      dropPct: first && last ? +((1 - last / first) * 100).toFixed(1) : null,
      seconds: +((Date.now() - t0) / 1000).toFixed(1) };
  } catch (e) { return { error: e.message }; }
}
function sustainedSvg(s) {
  if (!s || s.error || !s.segments || !s.segments.length) return '';
  const W = 420, H = 130, pad = 26;
  const max = Math.max.apply(null, s.segments.map(x => x.mbs)) * 1.15 || 1;
  const pts = s.segments.map((x, i) => {
    const px = pad + (W - pad * 2) * (s.segments.length === 1 ? 0.5 : i / (s.segments.length - 1));
    const py = H - pad - (H - pad * 2) * (x.mbs / max);
    return { px, py, v: x.mbs, mb: x.toMB };
  });
  const line = pts.map((p, i) => (i ? 'L' : 'M') + p.px.toFixed(1) + ' ' + p.py.toFixed(1)).join(' ');
  const dots = pts.map(p => '<circle cx="' + p.px.toFixed(1) + '" cy="' + p.py.toFixed(1) +
    '" r="3" fill="#0f766e"/><text x="' + p.px.toFixed(1) + '" y="' + (p.py - 7).toFixed(1) +
    '" font-size="9" text-anchor="middle" fill="#334155">' + p.v + '</text>').join('');
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + W + '" height="' + H +
    '" viewBox="0 0 ' + W + ' ' + H + '"><line x1="' + pad + '" y1="' + (H - pad) + '" x2="' + (W - pad) +
    '" y2="' + (H - pad) + '" stroke="#cbd5e1"/><line x1="' + pad + '" y1="' + pad + '" x2="' + pad +
    '" y2="' + (H - pad) + '" stroke="#cbd5e1"/><path d="' + line +
    '" fill="none" stroke="#0f766e" stroke-width="2"/>' + dots +
    '<text x="' + (W - pad) + '" y="' + (H - 8) + '" font-size="9" text-anchor="end" fill="#64748b">累计写入 MB →</text>' +
    '<text x="3" y="12" font-size="9" fill="#64748b">MB/s</text></svg>';
}

/* ==================== 5. 分档写入校验计划 ==================== */
function planVerify(cfg, volume) {
  const level = String(cfg.verifyLevel || '64');
  if (cfg.verify === false) return { enabled: false, mb: 0, label: '已跳过', estMinutes: 0 };
  if (level === '1024') return { enabled: true, mb: 1024, label: '1 GiB', estMinutes: 1 };
  if (level === 'full') {
    const free = Number(volume && volume.freeGB) || 0;
    // 留 2GB 给文件系统，避免写满导致卷异常；单次上限 200 GiB 防止无限期占用
    const mb = Math.max(64, Math.min(Math.floor((free - 2) * 1024), 200 * 1024));
    return { enabled: true, mb, label: '全盘可用空间约 ' + (mb / 1024).toFixed(1) + ' GiB',
      estMinutes: Math.round(mb / 1024 / 4), warn: true,
      warning: '将写入约 ' + (mb / 1024).toFixed(1) + ' GiB 并逐块回读，耗时可能以小时计，且会明显消耗固态写入寿命。仅可用于空盘或准备清空的盘。' };
  }
  return { enabled: true, mb: 64, label: '64 MiB', estMinutes: 1 };
}

/* ==================== 6. 批量台账（A4 可打印 / CSV） ==================== */
function ledgerRow(r, i) {
  const v = r.verdict || {}, e = v.evidence || {}, dev = r.device || {}, c = r.capacity || {}, b = r.bench || {};
  return {
    no: i + 1, drive: (r.cfg && r.cfg.drive) || '—', model: e.model || dev.model || '—',
    serial: e.serial || dev.serial || '—', actualGB: c.actualGB || '—', nominalGB: c.nominalGB || '—',
    category: v.categoryLabel || '需复核', level: v.level || 'idle',
    hours: e.hours === null || e.hours === undefined ? '—' : e.hours,
    count: e.count === null || e.count === undefined ? '—' : e.count,
    writes: e.writes === null || e.writes === undefined ? '—' : e.writes,
    read: e.read === null || e.read === undefined ? '—' : e.read,
    write: e.write === null || e.write === undefined ? '—' : e.write,
    iops4k: b.randRead && !b.randRead.error ? b.randRead.iops : '—',
    sustained: b.sustained && !b.sustained.error ? b.sustained.lastMBs : '—',
    verify: e.verify ? (e.verify.ok ? '通过' : '未通过') : '未执行',
    report: r.reportFile ? path.basename(r.reportFile) : '—',
    time: (r.finishedAt || '').replace('T', ' ').slice(0, 19)
  };
}
const LEDGER_COLS = [
  ['no', '#', 4], ['drive', '盘符', 6], ['model', '型号', 20], ['serial', '序列号', 15],
  ['actualGB', '认到GB', 8], ['nominalGB', '标称GB', 8], ['category', '结论', 13],
  ['hours', '通电h', 8], ['count', '次数', 7], ['writes', '写入GB', 9],
  ['read', '顺序读', 9], ['write', '顺序写', 9], ['iops4k', '4K读IOPS', 10],
  ['sustained', '持续写', 9], ['verify', '校验', 8], ['report', '报告文件', 30], ['time', '检测时间', 18]
];
function ledgerCsv(rows) {
  // Excel 会把 = + - @ 开头的单元格当公式执行；序列号来自盘固件，伪造盘可以构造这种值，
  // 前置一个单引号让 Excel 按文本处理（CSV 引号挡不住公式）。
  const q = (v) => {
    let s = String(v == null ? '' : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  return '\uFEFF' + LEDGER_COLS.map(c => q(c[1])).join(',') + '\r\n' +
    rows.map(r => LEDGER_COLS.map(c => q(r[c[0]])).join(',')).join('\r\n') + '\r\n';
}
function ledgerHtml(rows, meta) {
  const m = meta || {};
  const good = rows.filter(r => r.level === 'ok').length;
  const used = rows.filter(r => r.category === '疑似以旧充新' || r.category === '存在使用痕迹').length;
  const bad = rows.filter(r => r.level === 'bad').length;
  const css = '@page{size:A3 landscape;margin:10mm}*{box-sizing:border-box}' +
    'body{font:10px/1.45 "Microsoft YaHei","SimSun",sans-serif;color:#111;margin:0}' +
    'h1{font-size:16px;text-align:center;margin:0 0 2mm}' +
    '.sub{text-align:center;color:#475569;font-size:10px;margin:0 0 4mm}' +
    '.sum{display:flex;gap:8mm;justify-content:center;margin-bottom:4mm;font-size:11px}' +
    '.sum b{font-size:15px;margin-left:3px}' +
    'table{width:100%;border-collapse:collapse;font-size:9.2px}' +
    'thead{display:table-header-group}' +
    'th,td{border:1px solid #cbd5e1;padding:2px 4px;text-align:left;white-space:nowrap}' +
    'th{background:#e2e8f0;color:#1e293b;font-weight:700}' +
    'tr{page-break-inside:avoid}tbody tr:nth-child(even){background:#f8fafc}' +
    'td.ok{color:#15803d;font-weight:700}td.warn{color:#b45309;font-weight:700}td.bad{color:#b91c1c;font-weight:700}' +
    '.note{font-size:9.5px;color:#475569;margin-top:4mm}' +
    '.noprint{text-align:center;margin:5mm 0 0}.noprint button{font:12px "Microsoft YaHei";padding:5px 14px;margin:0 4px;cursor:pointer}' +
    '@media print{.noprint{display:none}}';
  const head = '<tr>' + LEDGER_COLS.map(c => '<th style="width:' + c[2] + '%">' + esc(c[1]) + '</th>').join('') + '</tr>';
  const body = rows.map(r => '<tr><td class="' + r.level + '">' + r.no + '</td>' +
    LEDGER_COLS.slice(1).map(c => '<td class="' + (c[0] === 'category' ? r.level : '') + '">' +
      esc(r[c[0]]) + '</td>').join('') + '</tr>').join('');
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>SSD 批量验货台账</title>' +
    '<style>' + css + '</style></head><body>' +
    '<h1>SSD 批量验货台账</h1><p class="sub">本机离线检测 · 数据未上传 · 生成时间 ' +
    esc(new Date().toLocaleString('zh-CN', { hour12: false })) +
    (m.batchId ? ' · 批次 ' + esc(m.batchId) : '') + '</p>' +
    '<div class="sum"><span>合计 <b>' + rows.length + '</b> 块</span><span style="color:#15803d">全新/正常 <b>' + good +
    '</b></span><span style="color:#b45309">使用痕迹 <b>' + used + '</b></span>' +
    '<span style="color:#b91c1c">异常 <b>' + bad + '</b></span></div>' +
    '<table><thead>' + head + '</thead><tbody>' + body + '</tbody></table>' +
    '<p class="note">说明：认到容量约 93% 标称属十进制→二进制换算正常；「使用痕迹」表示盘体良好但 SMART 有上机记录；' +
    '4K / 持续写为选测项，「—」表示本次未测。表头在打印多页时自动重复。' +
    '报告文件位于本机 reports 目录，可按文件名回查完整报告与凭证。</p>' +
    '<div class="noprint"><button onclick="window.print()">打印台账 / 另存 PDF</button>' +
    (m.csvUrl ? '<button onclick="location.href=\'' + esc(m.csvUrl) + '\'">下载 Excel 可打开的 CSV</button>' : '') +
    (m.labelsUrl ? '<button onclick="window.open(\'' + esc(m.labelsUrl) + '\',\'_blank\')">打印全部盘贴二维码标签</button>' : '') +
    '<button onclick="window.close()">关闭</button></div></body></html>';
}

/* ==================== 7. 按序列号复查 ==================== */
function collectHistory(reportDir) {
  let files = [];
  try { files = fs.readdirSync(reportDir).filter(f => f.toLowerCase().endsWith('.json')); } catch (e) { return []; }
  const out = [];
  for (const f of files) {
    try {
      const j = JSON.parse(fs.readFileSync(path.join(reportDir, f), 'utf8'));
      if (!j || !j.device) continue; // 诊断类 JSON 没有 device，跳过
      const v = j.verdict || {}, e = v.evidence || {}, dev = j.device || {}, c = j.capacity || {};
      const time = j.finishedAt || new Date(fs.statSync(path.join(reportDir, f)).mtime).toISOString();
      const serial = String(e.serial || dev.serial || '').trim();
      out.push({
        file: f, time, iso: new Date(time).toISOString(),
        key: serial || (dev.model + '|' + dev.sizeGB),
        keyType: serial ? 'serial' : 'model', serial: serial || '', model: e.model || dev.model || '—',
        drive: (j.cfg && j.cfg.drive) || '—', actualGB: c.actualGB || dev.sizeGB || null,
        hours: e.hours === null || e.hours === undefined ? null : Number(e.hours),
        count: e.count === null || e.count === undefined ? null : Number(e.count),
        writes: e.writes === null || e.writes === undefined ? null : Number(e.writes),
        life: e.life === null || e.life === undefined ? null : Number(e.life),
        category: v.categoryLabel || '—', level: v.level || 'idle',
        report: e.reportFile || (j.reportFile ? path.basename(j.reportFile) : '')
      });
    } catch (e) { /* 跳过损坏 / 非报告 JSON */ }
  }
  out.sort((a, b) => a.iso.localeCompare(b.iso));
  return out;
}
function historySummary(records) {
  const map = new Map();
  for (const r of records) {
    if (!map.has(r.key)) map.set(r.key, { key: r.key, keyType: r.keyType, serial: r.serial,
      model: r.model, actualGB: r.actualGB, items: [] });
    map.get(r.key).items.push(r);
  }
  return Array.from(map.values()).map(g => {
    const a = g.items[0], z = g.items[g.items.length - 1];
    const diff = (f) => (a[f] !== null && z[f] !== null && Number.isFinite(a[f]) && Number.isFinite(z[f]))
      ? +(z[f] - a[f]).toFixed(1) : null;
    return { key: g.key, keyType: g.keyType, serial: g.serial, model: g.model, actualGB: g.actualGB,
      times: g.items.length, first: a.time, last: z.time, lastLevel: z.level, lastCategory: z.category,
      deltaHours: diff('hours'), deltaWrites: diff('writes'), deltaCount: diff('count'),
      items: g.items };
  }).sort((a, b) => String(b.last).localeCompare(String(a.last)));
}
function trendSvg(items, field, label, color) {
  const pts = items.filter(x => x[field] !== null && Number.isFinite(x[field])).slice(-14);
  if (pts.length < 2) return '<p class="m">至少需要 2 次检测记录才能绘制「' + esc(label) + '」趋势。</p>';
  const W = 420, H = 150, pad = 34;
  const vals = pts.map(p => p[field]), max = Math.max.apply(null, vals), min = Math.min.apply(null, vals);
  const span = (max - min) || Math.max(1, max * 0.1);
  const coord = (p, i) => ({
    x: pad + (W - pad * 2) * (i / (pts.length - 1)),
    y: H - pad - (H - pad * 2) * ((p[field] - min + span * 0.15) / (span * 1.3))
  });
  const cs = pts.map(coord);
  const line = cs.map((p, i) => (i ? 'L' : 'M') + p.x.toFixed(1) + ' ' + p.y.toFixed(1)).join(' ');
  const marks = cs.map((p, i) => '<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) +
    '" r="3.2" fill="' + color + '"/><text x="' + p.x.toFixed(1) + '" y="' + (p.y - 8).toFixed(1) +
    '" font-size="9" text-anchor="middle" fill="#334155">' + pts[i][field] + '</text>' +
    '<text x="' + p.x.toFixed(1) + '" y="' + (H - 10) + '" font-size="8" text-anchor="middle" fill="#94a3b8">' +
    esc(String(pts[i].time).slice(5, 10)) + '</text>').join('');
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '">' +
    '<line x1="' + pad + '" y1="' + (H - pad) + '" x2="' + (W - pad) + '" y2="' + (H - pad) + '" stroke="#cbd5e1"/>' +
    '<line x1="' + pad + '" y1="' + pad + '" x2="' + pad + '" y2="' + (H - pad) + '" stroke="#cbd5e1"/>' +
    '<path d="' + line + '" fill="none" stroke="' + color + '" stroke-width="2"/>' + marks +
    '<text x="3" y="12" font-size="9" fill="#64748b">' + esc(label) + '</text></svg>';
}
function historyPage(group) {
  const rows = group.items.slice().reverse().map((r, i) => '<tr><td>' + (group.items.length - i) + '</td><td>' +
    esc(r.time.replace('T', ' ').slice(0, 19)) + '</td><td>' + esc(r.drive) + '</td><td>' +
    fmt(r.hours, ' h') + '</td><td>' + fmt(r.count, ' 次') + '</td><td>' + fmt(r.writes, ' GB') + '</td><td>' +
    fmt(r.life, ' %') + '</td><td>' + esc(r.category) + '</td><td>' + esc(r.report) + '</td></tr>').join('');
  const delta = (x, u) => x === null ? '—' : (x >= 0 ? '+' : '') + x + u;
  const css = '@page{size:A4;margin:12mm}body{font:11.5px/1.5 "Microsoft YaHei","SimSun",sans-serif;color:#111}' +
    'h1{font-size:17px;text-align:center;margin:0 0 2mm}h2{font-size:12px;border-left:4px solid #0f766e;padding-left:6px;margin:7mm 0 2mm}' +
    '.sub{text-align:center;color:#475569;font-size:10.5px}table{width:100%;border-collapse:collapse;font-size:10.5px}' +
    'th,td{border:1px solid #cbd5e1;padding:3px 6px;text-align:left}th{background:#f1f5f9}' +
    '.cards{display:flex;gap:4mm;justify-content:center;margin:4mm 0}.card{border:1px solid #cbd5e1;border-radius:6px;padding:3mm 5mm;text-align:center}' +
    '.card b{display:block;font-size:16px;color:#0f766e}.charts{display:flex;gap:3mm;flex-wrap:wrap;justify-content:center}' +
    '.m{color:#64748b;font-size:10.5px}.noprint{text-align:center;margin:5mm 0 0}.noprint button{font:12px "Microsoft YaHei";padding:5px 14px;cursor:pointer}' +
    '@media print{.noprint{display:none}}';
  return '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>复查趋势 · ' +
    esc(group.model) + '</title><style>' + css + '</style></head><body>' +
    '<h1>SSD 复查趋势报告</h1><p class="sub">' + esc(group.model) + ' · ' +
    (group.keyType === 'serial' ? '序列号 ' + esc(group.serial) : '按型号归集（SMART 序列号未读到）') +
    ' · 共 ' + group.times + ' 次检测 · 本机离线生成</p>' +
    '<div class="cards"><div class="card">检测次数<b>' + group.times + '</b></div>' +
    '<div class="card">通电增量<b>' + esc(delta(group.deltaHours, ' h')) + '</b></div>' +
    '<div class="card">写入增量<b>' + esc(delta(group.deltaWrites, ' GB')) + '</b></div>' +
    '<div class="card">通电次数增量<b>' + esc(delta(group.deltaCount, '')) + '</b></div></div>' +
    '<h2>一、历次检测记录（新 → 旧）</h2><table><tr><th>#</th><th>检测时间</th><th>盘符</th><th>通电时间</th>' +
    '<th>通电次数</th><th>主机写入</th><th>剩余寿命</th><th>结论</th><th>报告文件</th></tr>' + rows + '</table>' +
    '<h2>二、趋势曲线</h2><div class="charts">' +
    '<div>' + trendSvg(group.items, 'hours', '通电时间 (h)', '#0f766e') + '</div>' +
    '<div>' + trendSvg(group.items, 'writes', '主机写入 (GB)', '#b45309') + '</div></div>' +
    '<p class="m">增量按「最早一次 → 最近一次」计算。若数值回落，通常是换盘 / SMART 被清除 / 读到了不同磁盘，' +
    '请核对序列号与型号；建议每 3 个月复测一次，写入量异常激增需排查是否被用作下载盘或缓存盘。</p>' +
    '<div class="noprint"><button onclick="window.print()">打印 / 另存 PDF</button>' +
    '<button onclick="window.close()">关闭</button></div></body></html>';
}

/* ==================== 8. 零依赖 ZIP（store 模式） ==================== */
function crc32(buf) {
  const t = [];
  for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[i] = c >>> 0; }
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = t[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function zipStore(files) {
  const d = new Date();
  const dosTime = ((d.getHours() & 31) << 11) | ((d.getMinutes() & 63) << 5) | ((d.getSeconds() / 2) & 31);
  const dosDate = (((d.getFullYear() - 1980) & 127) << 9) | (((d.getMonth() + 1) & 15) << 5) | (d.getDate() & 31);
  const locals = [], centrals = [];
  let offset = 0;
  for (const f of files) {
    const name = Buffer.from(f.name, 'utf8');
    const data = Buffer.isBuffer(f.data) ? f.data : Buffer.from(String(f.data == null ? '' : f.data), 'utf8');
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(0, 8); lh.writeUInt16LE(dosTime, 10); lh.writeUInt16LE(dosDate, 12);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(0, 28);
    locals.push(lh, name, data);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8); ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(dosTime, 12); ch.writeUInt16LE(dosDate, 14);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(name.length, 28); ch.writeUInt16LE(0, 30); ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34); ch.writeUInt16LE(0, 36); ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);
    offset += 30 + name.length + data.length;
  }
  const cd = Buffer.concat(centrals), local = Buffer.concat(locals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(0, 4); end.writeUInt16LE(0, 6);
  end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(local.length, 16); end.writeUInt16LE(0, 20);
  return Buffer.concat([local, cd, end]);
}
function exportFiles(d) {
  const v = d.verdict || {}, e = v.evidence || {}, dev = d.device || {};
  const base = (d.jobId || 'report');
  const smartRaw = (d.cdi && d.cdi.ok && d.cdi.data && d.cdi.data.section) || '未读取到 SMART 原文';
  const brief = (d.augment && d.augment.qrBrief) || qrFor(d, 'brief');
  const full = (d.augment && d.augment.qrFull) || qrFor(d, 'full');
  const saved = Object.assign({}, d); delete saved.cdiRaw; delete saved.logs;
  return [
    { name: '01-检测报告.html', data: fs.existsSync(d.reportFile || '') ? fs.readFileSync(d.reportFile) : '' },
    { name: '02-A4验货凭证.html', data: fs.existsSync(d.voucherFile || '') ? fs.readFileSync(d.voucherFile) : '' },
    { name: '03-盘贴二维码标签.html', data: fs.existsSync(d.labelFile || '') ? fs.readFileSync(d.labelFile) : labelPage([labelItem(d)]) },
    { name: '04-二维码-简洁.svg', data: brief.svg },
    { name: '05-二维码-详细.svg', data: full.svg },
    { name: '06-二维码内容.txt', data: '【简洁版】\r\n' + brief.text + '\r\n\r\n【详细版】\r\n' + full.text },
    { name: '07-SMART原文.txt', data: smartRaw },
    { name: '08-检测数据.json', data: JSON.stringify(saved, null, 2) },
    { name: '09-使用说明.txt', data:
      'SSD 验货工作台 · 检测结果打包\r\n' +
      '型号：' + (e.model || dev.model || '—') + '\r\n序列号：' + (e.serial || '—') + '\r\n' +
      '结论：' + (v.categoryLabel || '—') + ' / ' + (v.title || '') + '\r\n' +
      '生成：' + (e.time || '—') + '\r\n报告编号：' + base + '\r\n\r\n' +
      '文件说明：\r\n' +
      '01 完整报告（含 SMART 原文、行动清单、执行日志）\r\n' +
      '02 A4 一页凭证（可直接打印或另存 PDF 发卖家）\r\n' +
      '03 A4 标签页（打印剪下贴到盘体，手机扫码看结果）\r\n' +
      '04/05 二维码矢量图（自包含文本，无需联网）\r\n' +
      '06 二维码里的原始文本（核对用）\r\n07 SMART 原始导出\r\n08 结构化数据\r\n\r\n' +
      '全部数据在本机离线生成，未上传任何服务器。\r\n' }
  ];
}

/* ==================== 9. 托盘脚本（PowerShell + WinForms，零外部组件） ==================== */
function trayScript(port, reportDir) {
  // 报告目录由调用方传入：工作台装在 ProgramData 时托盘不应再指向 %LOCALAPPDATA%
  const dir = String(reportDir || '');
  return `$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$port = ${Number(port)}
$url  = 'http://127.0.0.1:' + $port
$hdr  = @{ 'X-WB-Client' = '1' }
function Get-Instance {
  try {
    $r = Invoke-RestMethod -Uri ($url + '/api/env') -TimeoutSec 2 -UseBasicParsing -Headers $hdr
    return [string]$r.instance
  } catch { return '' }
}
$myInstance = Get-Instance
if ($myInstance -eq '') { exit }
$ni = New-Object System.Windows.Forms.NotifyIcon
try { $ni.Icon = [System.Drawing.SystemIcons]::Shield } catch { $ni.Icon = [System.Drawing.SystemIcons]::Application }
$ni.Text = 'SSD 验货工作台 · 运行中 (' + $port + ')'
$ni.Visible = $true
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$i1 = $menu.Items.Add('打开检测界面')
$i1.add_Click({ Start-Process $url })
$i2 = $menu.Items.Add('查看报告目录')
$i2.add_Click({ Start-Process 'explorer.exe' -ArgumentList '${dir.replace(/'/g, "''")}' })
$menu.Items.Add('-') | Out-Null
$i3 = $menu.Items.Add('退出工作台服务')
$i3.add_Click({ try { Invoke-WebRequest -UseBasicParsing -Uri ($url + '/api/shutdown') -Method POST -TimeoutSec 2 -Headers $hdr | Out-Null } catch {} })
$ni.ContextMenuStrip = $menu
$ni.add_DoubleClick({ Start-Process $url })
$script:fail = 0
$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 2500
$timer.add_Tick({
  $cur = Get-Instance
  # 用实例令牌判定：提权重启后端口被新进程占用，旧托盘应自行退出，避免双图标
  if ($cur -ne '' -and $cur -eq $myInstance) { $script:fail = 0 }
  else {
    $script:fail = $script:fail + 1
    if ($script:fail -ge 2) {
      $timer.Stop(); $ni.Visible = $false; $ni.Dispose()
      [System.Windows.Forms.Application]::Exit()
    }
  }
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
$ni.Visible = $false
`;
}

/* ==================== 10. 新手术语 ==================== */
const GLOSSARY = [
  { term: 'SMART', plain: '硬盘自己记录的健康档案', detail: '固件内置的自我监测数据，软件只能读取、不能修改，所以通电时间与写入量是判断新旧最硬的证据。' },
  { term: '通电时间', plain: '这块盘累计开机多少小时', detail: '全新盘通常只有几小时到几十小时。3118 小时≈130 天，不可能来自出厂检测。' },
  { term: '通电次数', plain: '累计开关机次数', detail: '与通电时间配合看：次数多、单次时间短，多为日常家用电脑；次数少、时间极长，可能是长期挂载。' },
  { term: '主机写入量', plain: '电脑往盘里一共写了多少数据', detail: '单位 GB。约 5TB 相当于把 480GB 盘写满 10 次以上，是「用过」的直接证据。' },
  { term: 'TBW', plain: '厂商标称的总写入寿命', detail: 'Terabytes Written，保修期内允许写入的总量。对比「主机写入量 / TBW」可估算损耗比例。' },
  { term: '剩余寿命', plain: '厂商估算还剩多少寿命', detail: '100% 表示几乎没磨损；低于 90% 说明已被明显消耗。' },
  { term: '05 / C5 / C6', plain: '坏扇区相关的三个计数', detail: '05 重映射扇区、C5 待处理扇区、C6 不可校正扇区，任何一项大于 0 都属盘体物理缺陷，建议停用退换。' },
  { term: '0C / F1 / F2', plain: '使用痕迹三件套', detail: '0C 通电次数、F1 主机写入、F2 主机读取。数值大不代表盘坏，只代表不是新盘。' },
  { term: '顺序读写', plain: '拷大文件时的速度', detail: 'SATA III 上限约 560 MB/s；读 561 / 写 512 MB/s 已顶到接口天花板。' },
  { term: '4K 随机 / IOPS', plain: '开机、开软件时的真实体验', detail: '小文件随机读写能力，用每秒操作次数 IOPS 衡量。顺序速度差不多时，4K 差距能决定系统卡不卡。' },
  { term: 'SLC 缓存', plain: '固态临时用来提速的高速区', detail: '盘会用一部分闪存模拟 SLC 加速写入，缓存用完后速度可能大幅下降。' },
  { term: '缓外速度', plain: '缓存用完后还能写多快', detail: '部分 QLC 盘缓外只有几十 MB/s。本工作台用「持续分块写入 + 强制 flush」近似观察掉速趋势，报告中标注为「近缓外」。' },
  { term: '写入-回读校验', plain: '写进去再读出来比对', detail: '能抓出坏块和扩容盘（写满后回绕覆盖）。档位越大越可靠，但越耗时、越消耗寿命。' },
  { term: '扩容盘', plain: '标称很大、实际很小的假盘', detail: '固件伪造容量，写超过真实容量就会覆盖旧数据。容量比低于 90% 或写入回读不一致是典型特征。' },
  { term: 'SATA III / NVMe', plain: '两种完全不同的接口', detail: 'SATA III 上限约 600 MB/s，NVMe 可达数千 MB/s。判读基准会按接口自动切换，不能拿 USB 的速度比 SATA。' },
  { term: 'UASP', plain: 'USB 硬盘盒的高速传输协议', detail: '支持 UASP 的盒子才能透传 SMART 并跑满速；老式 BOT 协议会限速且读不到健康信息。' },
  { term: '容量 93%', plain: '不是缩水，是换算单位不同', detail: '厂商按 1GB=10⁹ 字节，Windows 按 1GiB=2³⁰ 字节，480GB 显示为约 447.1GB 完全正常。' },
  { term: '-Sh', plain: 'DiskSpd 的「禁用缓存」开关', detail: '不加这个参数会读到内存缓存的假速度（曾出现 6890 MB/s）。工作台所有测速均已启用。' },
  { term: '疑似以旧充新', plain: '盘没坏，但不是新盘', detail: '与「盘体异常」严格分开：性能、健康、寿命都正常，问题在于是否按全新盘售卖。' },
  { term: '二维码标签', plain: '贴盘上、手机一扫看结果', detail: '二维码里是自包含文本，不联网、不依赖服务器；旁边同时印人眼可读摘要，扫码失败也能核对。' }
];

/* ==================== 11. 报告增强区块 ==================== */
function reportBlocks(d) {
  const a = d.augment || {};
  if (!a.ready) return '';
  let s = '';
  const b = d.bench || {};
  if ((b.randRead || b.randWrite) && !(b.randRead && b.randRead.error)) {
    s += '<h2>附加、4K 随机性能</h2><table><tr><th>项目</th><th>IOPS</th><th>速度</th><th>说明</th></tr>' +
      [['4K 随机读', b.randRead], ['4K 随机写', b.randWrite]].map(x =>
        '<tr><th>' + x[0] + '</th><td>' + (x[1] && !x[1].error ? x[1].iops : '—') + '</td><td>' +
        (x[1] && !x[1].error ? x[1].mbs + ' MB/s' : '—') + '</td><td>' +
        (x[1] && x[1].error ? esc(x[1].error) : 'QD32 / 4 线程 / 禁用缓存，反映开机与启动软件的真实体验') + '</td></tr>').join('') +
      '</table>';
  }
  const sw = b.sustained;
  if (sw && !sw.error && sw.segments && sw.segments.length) {
    s += '<h2>附加、持续写入速度曲线（近缓外）</h2>' +
      '<p class="m">累计写入 ' + sw.totalMB + ' MB，首段 ' + sw.firstMBs + ' MB/s → 末段 ' + sw.lastMBs +
      ' MB/s，掉速 ' + sw.dropPct + '%。' + (sw.dropPct > 40 ? '掉速明显，疑似 SLC 缓存耗尽后的 QLC / 缓外性能偏低。' : '速度较平稳。') +
      ' 注：Node 分块写入 + 强制 flush 为近似测量，用于观察趋势，不等同于实验室级缓外测速。</p>' +
      sustainedSvg(sw);
  }
  if (a.smartRows && a.smartRows.length) {
    s += '<h2>附加、SMART 明细表（中文对照 + 红黄绿标注）</h2>' + smartTableHtml(a.smartRows) +
      '<p class="m">红色 = 盘体缺陷或寿命明显消耗；黄色 = 使用痕迹 / 需关注；灰色 = 正常或仅供参考。</p>';
  }
  if (a.qrBrief) {
    s += '<h2>附加、盘贴二维码（手机扫码看结果）</h2>' +
      '<div style="display:flex;gap:18px;align-items:flex-start;flex-wrap:wrap">' +
      '<div style="width:150px;flex:none">' + a.qrBrief.svg.replace(/width="\d+" height="\d+"/, 'width="150" height="150"') +
      '<p class="m" style="text-align:center">简洁版 · ' + a.qrBrief.modules + '×' + a.qrBrief.modules + ' 模块</p></div>' +
      '<div style="flex:1;min-width:260px"><p class="m">二维码内容是<b>自包含文本</b>，不需要联网、不依赖本机服务；' +
      '打印《盘贴二维码标签》后剪下贴到盘体，即可看到型号、结论、容量、SMART 使用记录与速度。</p>' +
      '<p class="m"><b>扫码软件</b>：支付宝「扫一扫」或手机自带相机可直接显示全文；微信扫一扫会提示「暂不支持展示二维码中的文本内容」，' +
      '点「复制文本内容」后粘贴到聊天框即可查看（二维码内容本身正常，是微信不展示纯文本码）。</p>' +
      '<p class="m">建议打印尺寸 ≥ 25 mm 见方、黑白激光、100% 原尺寸。详细版二维码在标签页与打包文件中。</p>' +
      '<pre style="max-height:150px">' + esc(a.qrBrief.text.replace(/^\uFEFF/, '')) + '</pre></div></div>';
  }
  return s;
}

module.exports = {
  esc, fmt, cap, qrEncode, qrSvg, qrText, qrFor, labelPage, labelItem,
  SMART_META, smartRows, smartTableHtml, parseSpd, run4K, runSustained, sustainedSvg,
  planVerify, ledgerRow, LEDGER_COLS, ledgerCsv, ledgerHtml,
  collectHistory, historySummary, trendSvg, historyPage,
  crc32, zipStore, exportFiles, trayScript, GLOSSARY, reportBlocks
};
