'use strict';
/* 判读与解析的回归测试：用真实的 CDI /Copy 文本格式做样本，锁住几条容易回退的规则。
   运行：node --test tests/
   这些用例只看纯函数（parseCDI / parseSmartAttrs / judge / blockPattern / guardRequest / ledgerCsv），
   不启动服务、不碰真实磁盘。 */
const test = require('node:test');
const assert = require('node:assert');
const os = require('os');
const fs = require('fs');
const path = require('path');
const S = require('../app/server.js');
const F = require('../app/features.js');

const CDI_ONE = ` (1) Samsung SSD 870 EVO 500GB
----------------------------------------------------------------------------
           Model : Samsung SSD 870 EVO 500GB
        Firmware : SVT02B6Q
   Serial Number : S5Y2NG0R123456
       Disk Size : 500.1 GB
       Interface : Serial ATA
   Transfer Mode : SATA/600 | SATA/600
  Power On Hours : 3,118 hours
  Power On Count : 742 times
     Total Host Writes : 12,345 GB
     Temperature : 35 C
   Health Status : 不良 (89 %)
    Drive Letter : D:
-- S.M.A.R.T. --------------------------------------------------------------
ID Cur Wor Thr RawValues(6) Attribute Name
05 100 100 010 000000000003 Reallocated Sectors Count
09 099 099 000 000000000C2E Power On Hours
0C 099 099 000 0000000002E6 Power On Count
C5 100 100 000 000000000001 Current Pending Sector Count
`;

const CDI_TWO = ` (1) WDC WD10EZEX-08WN4A0
----------------------------------------------------------------------------
           Model : WDC WD10EZEX-08WN4A0
  Power On Hours : 40,000 hours
  Power On Count : 900 times
     Total Host Writes : 900 GB
   Health Status : 良好 (100 %)
    Drive Letter : E:
-- S.M.A.R.T. --------------------------------------------------------------
05 100 100 010 000000000000 Reallocated Sectors Count

 (2) Samsung SSD 870 EVO 500GB
----------------------------------------------------------------------------
           Model : Samsung SSD 870 EVO 500GB
  Power On Hours : 3 hours
  Power On Count : 4 times
     Total Host Writes : 5 GB
   Health Status : 良好 (100 %)
    Drive Letter : D:
-- S.M.A.R.T. --------------------------------------------------------------
05 100 100 010 000000000000 Reallocated Sectors Count
`;

function baseDevice(over) {
  return Object.assign({
    admin: true,
    device: { model: 'Samsung SSD 870 EVO 500GB', bus: 'SATA', usb: false, sizeGB: 465.8, serial: 'S5Y2NG0R123456' },
    capacity: { actualGB: 465.8, nominalGB: 500, ratio: 0.9316, nominalSource: 'model' },
    bench: { read: { readMBs: 520 }, write: { writeMBs: 480 } },
    verify: { ok: true, badBlocks: 0, verifiedMB: 64 },
    cfg: { drive: 'D:', sizeMB: 512, seconds: 3, verify: true, verifyLevel: '64' },
    link: null,
    cdi: { ok: true, data: null }
  }, over || {});
}

test('parseSmartAttrs 能解析中文 CDI 导出的属性行', () => {
  const rows = S.parseSmartAttrs(CDI_ONE);
  const ids = rows.map(r => r.id);
  assert.deepStrictEqual(ids, ['05', '09', '0C', 'C5']);
  const r05 = rows.find(r => r.id === '05');
  assert.strictEqual(r05.dec, 3);
  assert.strictEqual(r05.raw, '000000000003');
});

test('parseCDI 单盘文本直接采用，picked=only', () => {
  const d = S.parseCDI(CDI_ONE, { drive: 'D:', model: 'Samsung SSD 870 EVO 500GB' });
  assert.strictEqual(d.matched, true);
  assert.strictEqual(d.picked, 'letter');
  assert.strictEqual(d.life, '89');
  assert.strictEqual(d.hours, '3,118');
});

test('parseCDI 多盘按盘符定位到正确的盘', () => {
  const d = S.parseCDI(CDI_TWO, { drive: 'D:', model: 'Samsung SSD 870 EVO 500GB' });
  assert.strictEqual(d.picked, 'letter');
  assert.strictEqual(d.sections, 2);
  assert.strictEqual(d.hours, '3');
  const e = S.parseCDI(CDI_TWO, { drive: 'E:', model: '' });
  assert.strictEqual(e.hours, '40,000');
});

test('parseCDI 多盘且定位不到时不得猜测（matched=false）', () => {
  const d = S.parseCDI(CDI_TWO, { drive: 'Z:', model: '不存在的型号' });
  assert.strictEqual(d.matched, false);
  assert.strictEqual(d.picked, 'fallback');
});

test('健康状态「不良」判为盘体异常（中文语言包 GOOD/CAUTION/BAD = 良好/警告/不良）', () => {
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(CDI_ONE, { drive: 'D:' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'defect');
  assert.ok(v.defects.some(x => x.includes('不良')), v.defects.join('|'));
});

test('健康状态「警告」判为盘体异常', () => {
  const raw = CDI_ONE.replace('不良 (89 %)', '警告 (96 %)');
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(raw, { drive: 'D:' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'defect');
  assert.ok(v.defects.some(x => x.includes('警告')));
});

test('寿命 89% 属磨损，归入使用痕迹而不是盘体缺陷', () => {
  const raw = CDI_ONE
    .replace('不良 (89 %)', '良好 (89 %)')
    .replace('Power On Hours : 3,118', 'Power On Hours : 2')
    .replace('Power On Count : 742', 'Power On Count : 3')
    .replace('Total Host Writes : 12,345', 'Total Host Writes : 4')
    .replace('000000000003 Reallocated Sectors Count', '000000000000 Reallocated Sectors Count')
    .replace('000000000001 Current Pending Sector Count', '000000000000 Current Pending Sector Count');
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(raw, { drive: 'D:' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'used', JSON.stringify(v));
  assert.ok(v.usage.some(x => x.includes('剩余寿命 89%')), v.usage.join('|'));
});

test('寿命低于 80% 才按接近寿命终点处理', () => {
  const raw = CDI_ONE
    .replace('不良 (89 %)', '良好 (72 %)')
    .replace('000000000003 Reallocated Sectors Count', '000000000000 Reallocated Sectors Count')
    .replace('000000000001 Current Pending Sector Count', '000000000000 Current Pending Sector Count');
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(raw, { drive: 'D:' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'defect');
  assert.ok(v.defects.some(x => x.includes('72%')));
});

test('SMART 未能定位到目标盘时，结论降级为需复核', () => {
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(CDI_TWO, { drive: 'Z:', model: '不存在的型号' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'incomplete');
  assert.ok(v.reviews.some(x => x.includes('未能按盘符')));
});

test('全新盘（SMART 阈值内 + 容量相符 + 校验通过）判为 fresh', () => {
  const raw = CDI_ONE
    .replace('不良 (89 %)', '良好 (100 %)')
    .replace('Power On Hours : 3,118', 'Power On Hours : 2')
    .replace('Power On Count : 742', 'Power On Count : 3')
    .replace('Total Host Writes : 12,345', 'Total Host Writes : 4')
    .replace('000000000003 Reallocated Sectors Count', '000000000000 Reallocated Sectors Count')
    .replace('000000000001 Current Pending Sector Count', '000000000000 Current Pending Sector Count');
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(raw, { drive: 'D:' }) } });
  const v = S.judge(d);
  assert.strictEqual(v.category, 'fresh', JSON.stringify({ defects: v.defects, usage: v.usage, reviews: v.reviews }));
});

test('每块校验数据必须互不相同（否则容量回绕检测失效）', () => {
  const seed = Buffer.alloc(4 * 1024 * 1024, 7);
  const a = S.blockPattern(seed, 0), b = S.blockPattern(seed, 1), c = S.blockPattern(seed, 2);
  assert.ok(!a.equals(b));
  assert.ok(!b.equals(c));
  assert.strictEqual(a.length, 4 * 1024 * 1024);
});

test('verifyData 写入后回读通过，块内容按块号区分', async () => {
  const f = path.join(os.tmpdir(), 'wb-verify-test.bin');
  const r = await S.verifyData(f, 8, () => {});
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.badBlocks, 0);
  const fd = fs.openSync(f, 'r');
  const a = Buffer.alloc(16), b = Buffer.alloc(16);
  fs.readSync(fd, a, 0, 16, 0);
  fs.readSync(fd, b, 0, 16, 4 * 1024 * 1024);
  fs.closeSync(fd);
  assert.notStrictEqual(a.toString('hex'), b.toString('hex'));
  fs.unlinkSync(f);
});

test('请求来源校验：Host 不符 / 缺客户端头 / 跨站声明一律拒绝', () => {
  const mk = (h) => ({ headers: Object.assign({ host: '127.0.0.1:' + 8778, 'x-wb-client': '1' }, h), url: '/api/env' });
  assert.strictEqual(S.guardRequest(mk({})), null);
  assert.ok(S.guardRequest(mk({ host: 'evil.example' })));
  assert.ok(S.guardRequest(mk({ host: '127.0.0.1:9999' })));
  assert.ok(S.guardRequest({ headers: { host: '127.0.0.1:8778' }, url: '/api/env' }));
  assert.ok(S.guardRequest(mk({ 'sec-fetch-site': 'cross-site' })));
  assert.strictEqual(S.guardRequest(mk({ 'sec-fetch-site': 'same-origin' })), null);
  // 静态页不要求客户端头
  assert.strictEqual(S.guardRequest({ headers: { host: 'localhost:8778' }, url: '/' }), null);
});

test('台账 CSV 对公式型单元格做转义', () => {
  const csv = F.ledgerCsv([{ model: '=cmd|\' /C calc\'!A0', serial: '+1', category: '-x', level: 'ok' }]);
  assert.ok(csv.includes('"\'=cmd|'), csv);
  assert.ok(csv.includes('"\'+1"'));
  assert.ok(csv.includes('"\'-x"'));
});

test('评审回归：报告不再出现“软件无法伪造”“排除扩容盘”这类过强表述', () => {
  const d = baseDevice({ cdi: { ok: true, data: S.parseCDI(CDI_ONE, { drive: 'D:' }) } });
  d.verdict = S.judge(d);
  d.cfg = { drive: 'D:', sizeMB: 512, seconds: 3, verify: true, verifyLevel: '64' };
  const html = S.buildReport(d);
  assert.ok(!html.includes('软件无法伪造'));
  assert.ok(!html.includes('排除扩容盘'));
  assert.ok(html.includes('测速参数'));
});

test('USB 测速历史 CSV：带引号逗号的父设备字段能正确解析', () => {
  const f = path.join(os.tmpdir(), 'wb-usb-history-test.csv');
  fs.writeFileSync(f, '\uFEFFTime,Drive,SizeMiB,WriteThrough_MBs,NormalWrite_MBs,UnbufferedRead_MBs,Parent,HubType\r\n' +
    '2026-12-02 10:00:00,F:,1024,40.0,55.2,42.4,"USB,VID_214B&PID_0100&5",USB20_HUB\r\n', 'utf8');
  const rows = S.usbHistory(f);
  fs.unlinkSync(f);
  assert.strictEqual(rows.length, 1);
  assert.strictEqual(rows[0].drive, 'F:');
  assert.strictEqual(rows[0].unbufferedRead, 42.4);
  assert.strictEqual(rows[0].parent, 'USB,VID_214B&PID_0100&5');
});

test('USB 历史 CSV 无表头时第一条记录不被丢弃', () => {
  const f = path.join(os.tmpdir(), 'wb-usb-history-nohdr.csv');
  fs.writeFileSync(f, '2026-12-02 11:00:00,F:,512,38.1,60.0,45.5,"USB20_HUB",x\r\n', 'utf8');
  const rows = S.usbHistory(f);
  fs.unlinkSync(f);
  assert.strictEqual(rows.length, 1);
  assert.strictEqual(rows[0].sizeMiB, 512);
  assert.strictEqual(rows[0].unbufferedRead, 45.5);
});
