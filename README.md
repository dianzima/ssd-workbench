# SSD 验货工作台

一块硬盘到底是不是新的、有没有坏块、速度对不对得上标称——这个工具把「验货」这件事做成一份可以直接发给卖家的证据。

单文件绿色版 Windows 工具，双击即用，离线运行，不上传任何数据。内置 CrystalDiskInfo（读 SMART）+ DiskSpd（测速），外层是自写的 Node 本地服务与中文判读逻辑。

![界面](docs/证据-安装后界面.png)

## 它做什么

- **读 SMART**：通电时间 / 通电次数 / 主机写入 / 剩余寿命 / 坏扇区计数，中文对照、红黄绿标注
- **三分级判读**：`盘体异常`（质量问题）/ `使用痕迹`（新旧问题）/ `需复核`（条件不足）——三件事分开说，二手盘不会被误判成坏盘
- **真实测速**：DiskSpd 顺序读写 + 4K 随机 + 持续写入（看缓外掉速），按内置 SATA / NVMe / USB 自动切换判读基准
- **写入-回读校验**：每块内容带块号，能发现块错位与容量回绕（不是简单重复写同一份 pattern）
- **交付物**：中文报告 HTML + 一页 A4 退换货凭证 + 盘贴二维码 + 批次台账 CSV + 资料打包 ZIP
- **USB 链路体检 / 复测**：回溯 PnP 设备树识别 USB 2.0 HUB / BOT；第 ⑥ 页签可做直写 / 正常写 / 无缓冲读三项复测，自动记录历史 CSV 做换线前后对比（只允许外接盘，临时文件测完即删）

## 目录结构

```
app/       应用源码（零依赖 Node）
  server.js    本地服务、任务流水线、报告/凭证生成、判读
  features.js  SMART 明细、分档校验、台账、二维码、ZIP、托盘
  qrcode.js    二维码编码库（Kazuhiko Arase, MIT）
  index.html   单页界面
  usb_speedtest.ps1  USB 链路复测脚本（由本地服务调用，也可单独运行）
boot/      安装与启动
  setup.cmd    安装/升级（ProgramData + ACL + 自提权）
  boot.ps1     完整性校验 → 选端口 → 拉起服务 → 开浏览器
  7za.exe      7-Zip 命令行（LGPL，用于解压载荷）
docs/      使用说明与校验模板
tests/     判读与解析的回归测试（node:test）
build.ps1  一键打包（语法检查 → 测试 → 组包 → IExpress 出单文件 exe）
```

## 构建

需要 Windows 10/11、PowerShell 5.1+、[7-Zip](https://www.7-zip.org/)（`C:\Program Files\7-Zip\7z.exe`）、以及一份已安装的运行时与检测工具（默认取 `%ProgramData%\SSD-Workbench\app`）。

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

产物在 `dist\`：单文件 exe + 使用说明 + 文件校验（SHA256）。

IExpress 由系统自带（`iexpress.exe`）生成自解压包，`setup.cmd` 负责解压到 `%ProgramData%\SSD-Workbench` 并收紧 ACL。

## 测试

```powershell
node --test tests\judge.test.js
```

覆盖：SMART 属性解析、多盘段落定位、健康状态中文/英文、寿命分界、扩容盘降级、请求来源校验、CSV 公式注入、报告文案回归、USB 历史 CSV 解析。

## 安全设计

- 服务只监听 `127.0.0.1`，并校验 `Host` 必须是本机实际端口（防 DNS rebinding）
- `/api/*` 要求 `X-WB-Client` 头：HTML 表单与跨站 fetch 加不了自定义头，预检必然失败（防 CSRF）
- 拒绝 `Sec-Fetch-Site: cross-site`；响应带 `X-Frame-Options: DENY` 与 CSP（防点击劫持）
- 安装在 `%ProgramData%`，目录权限只有 Administrators/SYSTEM 可写：中等完整性进程无法替换 `server.js` 后借下次提权执行
- 每次启动按 `integrity.txt` 校验文件 SHA256，不符则拒绝启动
- 检测前强制重扫磁盘并做写保护校验；系统盘默认禁止「全盘写入校验」

## 已知限制

- SMART 由硬盘固件提供，本软件只读取、不改写；翻新盘 / 山寨主控可以改写 SMART，不能当防伪证据
- 64 MiB / 1 GiB 校验档只覆盖盘首一段，识别不了「标称 2TB 实际 64GB」的假容量盘；确认容量请用「全盘」档或 h2testw 类工具
- 测速参数为 DiskSpd 单线程 / 队列 8 / 1 MB 块 / 关闭缓存，与 CrystalDiskMark 默认参数不同，数值不能直接对比
- 未购买代码签名，首次运行会有 SmartScreen 提示
- 服务只做浏览器跨站隔离（Host / Sec-Fetch-Site / 自定义头），不认证同机其他进程：本机其它用户或恶意程序若已能访问 `127.0.0.1`，仍可调用 API。单用户自用可接受；多人共用机器建议只装在专用测试机

## 第三方组件

- CrystalDiskInfo 9.9.5、CrystalDiskMark 9.0.3（含 DiskSpd 2.2.0）——版权归 CrystalMark Inc.，**不在本仓库分发**，仅在构建产物中由官方绿色版打包，商用/批量分发前请自行确认其许可条款
- 7-Zip 25.01（`boot/7za.exe`）——GNU LGPL
- qrcode.js——MIT（Kazuhiko Arase）

## 许可

Copyright (c) 2026 dianzima (https://github.com/dianzima)

本项目以 [PolyForm Noncommercial License 1.0.0](LICENSE) 发布：允许个人学习、研究、测试、爱好项目等**非商业**使用与修改，**禁止任何商业用途**。

说明：该许可证不是 OSI 认可的开源许可证，属于 source-available（源码可获取）；如需商业授权，请联系作者。
