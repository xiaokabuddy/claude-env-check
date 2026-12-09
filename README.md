# Claude 环境检测 (Claude Environment Check)

一款面向 Claude / 海外 AI 日常使用场景的轻量级本机 IP 与网络环境检测工具，支持 **macOS（零依赖原生 App，约 3 MB）** 与 **Windows 10/11（一键脚本启动）**。在同一轮检测中并行对照 **浏览器**、**系统原生网络栈** 与 **检测进程（`curl`）** 的公网出口，并结合系统代理、DNS、Clash Verge / Mihomo 节点配置、本机时区与地区设置，帮助快速定位代理分流、IP 纯净度与环境差异。

> 所有采集均为**本机只读**：不修改系统代理、DNS、路由或定位设置，不上传凭据或私有环境变量；本地接口仅监听 `127.0.0.1` 回环地址并校验同源短期会话。

---

## 核心功能

- **三入口公网 IPv4 并行对照**：同时采样网页侧 `fetch`、macOS `URLSession` 与 `curl` 进程的公网 IPv4，直观判断是否走同一出口。
- **汇聚型代理链路拓扑**：展示三入口 → 代理方式（HTTPS 系统代理 / 进程环境变量与隧道提示）→ Clash Verge / Mihomo 默认规则节点（支持识别多跳链式代理的中转与落地节点）→ 实测公网出口。
- **设备环境同屏对照**：对照浏览器与 macOS 系统的时区、语言、地区设置，并直接标注出口 IP 归属时区。
- **IPv6 与 WebRTC 真实原因诊断**：
  - 结合本机网卡公网 IPv6、IPv6 默认路由、代理 IPv6 开关与原生 `URLSession` 错误分类，区分「代理未开启 IPv6」「代理节点不支持 IPv6」「本机无公网 IPv6」「超时」等原因。
  - 结合代理节点 UDP 开关、本机只读 RFC 5389 UDP STUN 探测与浏览器 mDNS 隐藏状态，区分「代理节点未开启 UDP」「浏览器拦截了 WebRTC 公网 IP」「网络未放行 STUN UDP」等原因，并支持行内一键重测。
- **IP 纯净度与家宽/机房识别**：并行查询 `ipquery.io`、`proxycheck.io`、`ipwho.is`、`ipinfo.io`、`geojs.io`、`ip.sb`，展示网络类型（住宅/家宽、机房/数据中心、商业宽带、移动网络）、第三方 IP 纯净度风险分、Proxy/VPN/Tor 标签及多库归属交叉对照。
- **环境风险指数（产品自定排查优先级）**：根据报告事实计算 0–100 排查分（规则详见 [docs/risk-scoring.md](docs/risk-scoring.md)），缺测项保持未知、绝不自动标绿通过。
- **精简双详单**：所有明细收敛在「评分与 IP 情报」和「链路与网络数据」两个无嵌套弹窗内；左侧底部保留当前会话最近 12 条内存记录。

---

## 安装与使用（Mac App）

### 方式一：下载或本地打包 `.dmg`
- 支持 **macOS 13.0+（Apple Silicon & Intel 通用包）**，原生 Swift（`WKWebView` + 本机只读回环服务），**无需安装 Node.js 或 Xcode**。
- 前往 [Releases](https://github.com/xiaokabuddy/claude-env-check/releases/latest) 下载 `IP-Check-macOS-universal.dmg`，打开后将 **「IP 检测.app」** 拖入 `Applications`（应用程序）即可双击使用。

#### 首次打开提示“无法验证开发者 / 已损坏”怎么办？
开源免费版本默认使用本地 Ad-hoc 签名（未购买 Apple Developer 公证证书），首次从网络下载后 macOS Gatekeeper 可能会拦截。可在终端执行以下任一方式放行：

```sh
xattr -cr "/Applications/IP 检测.app"
```

或在「系统设置 → 隐私与安全性」中点击 **仍要打开**。

### 方式二：自己从源码打包 Mac App & DMG
需要 macOS、Node.js（20.19+ 或 22.12+）以及 Xcode Command Line Tools（`xcode-select --install`）：

```sh
npm ci
npm run build:mac
```

构建完成后产出位于 `release/` 目录：
- `release/IP 检测.app`（可直接双击运行）
- `release/IP-Check-macOS-universal.dmg`（支持 Apple Silicon 与 Intel Mac，macOS 13.0+ 通用安装包）

---

## 安装与使用（Windows 10 / 11）

Windows 通过内置只读 PowerShell、`curl.exe` 与 Clash Verge Named Pipe（`\\.\pipe\verge-mihomo`）采集本机系统代理、DNS、路由、设备地区/时区、IPv6/UDP 诊断及三入口公网出口（目前暂未提供独立 `.exe` 安装包，通过 Node.js 一键启动）。

### 环境要求
- **Windows 10（1803+）或 Windows 11**（系统自带 PowerShell 与 `curl.exe`）
- **Node.js**：20.19+（20.x）或 22.12+（推荐 LTS，前往 [nodejs.org](https://nodejs.org/) 下载安装）

### 方式一：双击一键启动（推荐）
1. 下载代码：点击仓库右上角 **Code → Download ZIP** 解压，或执行 `git clone https://github.com/xiaokabuddy/claude-env-check.git`。
2. 双击根目录下的 **`start-windows.bat`**：
   - 首次运行会自动执行 `npm ci` 安装依赖；
   - 启动完成后会自动打开浏览器访问 `http://127.0.0.1:4174/`；
   - 关闭命令行窗口即停止本地服务。

### 方式二：手动命令行运行（PowerShell / CMD）

```powershell
git clone https://github.com/xiaokabuddy/claude-env-check.git
cd claude-env-check
npm ci
npm run dev -- --port 4174 --strictPort
```

随后在浏览器打开 `http://127.0.0.1:4174/` 即可使用。

> **Windows 权限与安全说明**：所有系统信息均通过只读命令采集（注册表 `HKCU\...\Internet Settings`、系统 DNS/路由/网卡、`curl.exe`），不修改任何系统设置，也不需要管理员权限；本地桥接仅监听 `127.0.0.1` 回环地址。

---

## 本地开发与测试

```sh
# 安装依赖
npm ci

# 启动开发预览（本地回环，默认端口可自定义）
npm run dev -- --port 4174 --strictPort

# 生产构建（前端 + Sites 产物）
npm run build

# 运行全部单元测试
npm test
```

### 目录结构

```text
├── src/                  # React 界面、浏览器探测、报告组装、风险评分引擎
├── server/               # Vite 开发/预览模式使用的本机只读桥接服务
├── macos/                # 原生 Mac App（Swift WKWebView 壳、回环服务、采集器与图标生成）
├── start-windows.bat     # Windows 一键安装依赖并启动脚本
├── scripts/              # Mac App / DMG 与 Sites 打包脚本
├── tests/                # 单元测试（评分、探针、代理链、安全边界与打包校验）
└── docs/                 # 检测参数边界与评分规则说明
```

---

## 隐私、安全与边界说明

- **只读与脱敏**：代理凭据、私有 PAC 路径、完整环境变量均经过脱敏或排除；仅将实际测得的**公网 IP** 发往公开地理与纯净度接口（`ipquery.io`、`proxycheck.io`、`ipwho.is`、`ipinfo.io`、`geojs.io`、`ip.sb`）查询归属、时区、ASN、网络类型与代理标签。
- **非官方风控 / 非封号概率**：「环境风险指数」与第三方「IP 纯净度」均为参考线索，不代表 Anthropic / Claude 或任何平台的官方评分。
- **当前能力边界**：
  - 系统 DNS 为本机配置读取，并非自有权威 DNS 泄漏回执测试。
  - IP 黑名单（DNSBL）与近 90 天滥用举报次数（如 AbuseIPDB）尚未接入免费无密钥接口，界面如实显示「未接入数据源」。
  - 代理链图中的中间节点来自代理软件默认 `Match` 规则配置，仅作配置参考，不代表已验证单次请求的中间转发跳。

---

## License

[MIT](LICENSE)
