# 检测参数与采集边界

更新：2026-12-03。

当前已接入本地真实采集。下面的完整字段表同时包含已实现能力和后续方案，具体实现范围以本节为准。

- 浏览器：直接请求 ipify IPv4/IPv6 端点，读浏览器时区、语言和 UTC 偏移；实际 HTTPS 多次抽样与 WebRTC STUN 候选采集。
- Mac：本机只读系统设置、代理、配置DNS、接口与路由；Swift URLSession采样代表Mac系统请求。
- 代理节点：固定本机 Clash Verge Unix socket，只读 Mihomo `/version`、`/configs`、`/rules`、`/proxies`。依据默认 Match 规则解析策略组当前选项和 dialer-proxy 依赖；这是运行配置，不是三入口实测路径。未知节点、无默认规则、循环依赖、接口失败分别保留原因。`/connections`仅保留近期ipify目标的简短记录，不绑定当前扫描或入口，不进入风险评分。接口依据：[Mihomo API](https://wiki.metacubex.one/api/)。
- 检测进程：curl继承本服务进程的代理变量，不代表任意Terminal窗口；仅显示选定代理字段且脱敏。
- 情报：IPWho.is免费接口返回的归属、ASN、组织、时区；不把没有提供的网络类型或标签推断出来。
- 未实现：自有权威DNS回执/ECS、全应用目标路由、Claude登录会话网络、30秒五次长期/固定窗口观测、完整多库及黑名单/滥用/隐私情报。

本地桥接仅允许回环地址和同源请求，短期token绑定请求。网络探针有实际时间、目标和地址族。公共ipify不回显产品签名nonce，不能冒充拥有受控探针的端到端会话认证能力。

## 状态与来源约定

- 配置、网络回执、情报库标签分别保存。代理“已配置”不等于某次请求确实经过该代理，情报库“识别为 VPN”也不等于当前 Mac 开启了 VPN。
- 每条观测保留采集端、目标、地址族、时间、状态和来源。网络样本另保存会话 ID 与短期 nonce，避免混合不同入口或不同轮次。
- 界面区分“等待检测”“正在检测”和结束后的具体结果；IPv6保留timeout/http_error/invalid_response/network_or_browser_error，WebRTC保留ice_complete/timeout/unsupported/setup_failed及耗时。缺少公网地址仍是未知，不把结束、超时或空结果写成“正常”“无泄漏”或“通过”。
- 只有查询成功、供应商明确返回否定且该字段在其覆盖范围内，才可显示该来源“未识别”或“未命中”。不能推导成所有来源均未识别。
- 时区、语言、地区和系统版本是环境观测，不改变公网 IP，不计作 IP 纯净度或封号概率。
- 代理地址仅记录协议、主机、端口。用户名、密码、查询令牌和完整私有 PAC URL 不进入日志；不能自动上传完整终端环境变量。

## 连接与代理

| 字段 | 采集端 | 采集方式 | 未知与限制 | 是否直接影响出口 |
| --- | --- | --- | --- | --- |
| 连接接口、接口类型 | Mac | 指定连接的 `NWPath` / `NWInterface`，读取接口名称与 Wi-Fi、有线等类型。[1] | 网页无法可靠枚举 Mac 接口；可用接口不等于请求实际使用的接口 | 接口变化可能改变路由与公网出口 |
| 隧道接口，如 utun | Mac | 原生接口枚举，并与实际连接路径交叉核对 | 只能据实显示“发现隧道接口”；接口名不证明商业 VPN 开启、流量全部经过隧道或所属软件。第三方 App 也不能通过自身 `NETunnelProviderManager` 枚举全部其他 App 的 VPN 配置。[2] | 实际承载请求的隧道可能改变出口；接口存在本身不证明改变 |
| 默认路由、网关 | Mac | 原生路由查询，结合连接对应的 `NWPath.gateways` 与实际路径。[1][3] | 默认路由只是参考；按目标路由、接口绑定、隧道规则可以改变某次连接路径 | 实际选中的路由直接影响路径，未必改变 NAT 后的公网地址 |
| HTTP 系统代理 | Mac | `CFNetworkCopySystemProxySettings` 的 HTTP 启用、主机和端口字段。[4] | 配置被读取不代表应用采用它；浏览器独立代理也可能不同 | 应用实际采用时可能改变出口 |
| HTTPS 系统代理 | Mac | 同上，读取 HTTPS 配置。[4] | HTTPS 目标使用的代理与代理服务器自身连接协议是不同概念 | 应用实际采用时可能改变出口 |
| SOCKS 系统代理 | Mac | 同上，读取 SOCKS 启用、主机和端口。[4] | 需结合具体应用与请求回执验证 | 应用实际采用时可能改变出口 |
| PAC、自动发现 | Mac | 读取配置；针对指定检测 URL 执行系统代理决策。[4] | PAC 可能按目标返回不同代理或直连；脚本获取/执行失败显示未知，不能默认直连 | 目标决策被采用时可能改变出口 |
| 系统代理绕过规则 | Mac | 读取 exceptions、简单主机名排除；针对检测目标判定是否匹配。[4] | 只展示配置条数不足以证明当前目标绕过代理 | 命中且被采用时可能改变出口 |
| `http_proxy` / `HTTP_PROXY` | CLI | 在用户发起检测的实际 shell 进程读取是否设置及脱敏目标；记录 CLI 工具及版本。[5] | curl 只采用小写 `http_proxy`，不采用大写 `HTTP_PROXY`；其他程序行为需分别核实。GUI App 的环境不能代表当前终端 | 被具体工具采用时可能改变出口 |
| `https_proxy` / `HTTPS_PROXY` | CLI | 同上，读取协议专属变量。[5] | 记录实际被工具采用的变量，不仅报告“存在” | 被采用时可能改变出口 |
| `all_proxy` / `ALL_PROXY` | CLI | 同上，读取通用代理变量。[5] | 对 curl，协议专属变量优先于通用变量 | 被采用时可能改变出口 |
| `no_proxy` / `NO_PROXY` | CLI | 读取脱敏规则，并使用检测工具实际的域名/IP 匹配语义核对目标。[5] | 不同工具的规则语义可能不同；不能根据字符串存在直接判直连 | 命中且被采用时可能改变出口 |

## 出口与网络探针

以下受控探针设计属于本产品的采集方案，不是 Apple 或浏览器承诺的全网观测能力。

| 字段 | 采集端 | 采集方式 | 未知与限制 | 是否直接影响出口 |
| --- | --- | --- | --- | --- |
| IPv4 出口 | 网页 / Mac / CLI → 探针 | 各端请求同一受控 IPv4-only HTTPS 端点，由服务端记录连接源地址；绑定角色、nonce 与时间 | 超时、CORS 或无有效回执显示未取得样本；不能用服务端自身地址代替客户端源地址 | 是出口观测，不是改变 IP 的参数 |
| IPv6 出口 | 网页 / Mac / CLI → 探针 | 请求 IPv6-only 端点；Mac 同时记录路径是否支持 IPv6。[1] | 路径支持 IPv6 不等于公网探测成功；请求失败不等于系统没有 IPv6 | 选择地址族可能形成不同路径；字段本身是观测 |
| 三入口出口对照 | 网页 / Mac / CLI + 探针 | 对同目标、同地址族、同采样窗口的有效回执作比较 | 只有完整且可比的样本才能判一致；不同目标、时间或地址族不能直接判泄露。结果不代表某个第三方登录会话 | 提供路径差异线索 |
| HTTPS 往返延迟 | 网页 / Mac / CLI → 探针 | 使用单调计时器记录固定探针请求起止；保存目标、连接复用情况和测量定义 | 包含服务端处理及可能的建连开销，不等于 ICMP ping 或全网速度；缓存响应应排除 | 不改变出口，仅反映该探针的连接表现 |
| 成功请求数 | 网页 / Mac / CLI → 探针 | 保存成功数 / 尝试总数；成功需同时满足约定 HTTP 状态、有效 JSON、nonce 和角色匹配 | 仅 HTTP 200 不足以算有效样本；超时、格式错误、跨会话回执分别计失败 | 不改变出口，仅反映采样完成情况 |
| 30 秒 IPv4 出口变化 | 单一入口 → 固定探针 | 在 0、7.5、15、22.5、30 秒发起五次 IPv4 请求；保存每次地址、完成时间、成功数、不同地址数和切换次数 | “30 秒内 5 次均相同”仅描述此窗口与目标，不代表长期固定或所有网站相同。缺样本时显示“采样不完整”，不能判稳定；网络接口或代理配置发生变化须记录并切分观测段 | 不改变出口，观测变化 |
| DNS 解析器回执 | 网页 / Mac / CLI → 自有权威 DNS | 请求带唯一 nonce 的子域；权威日志记录递归解析器来源、查询时间和地址族 | 回执地址通常是递归解析器，不能把其所在地当用户所在地；无回执保持未知，缓存与超时要区分 | DNS 影响解析路径与目标选择，不直接等同 HTTPS 出口 |
| DNS ECS 子网 | 权威 DNS 探针 | 读取请求中的 EDNS Client Subnet 选项。[6] | 无 ECS 显示未携带；ECS 可能是截断子网，不是完整公网地址 | 提供解析路径与暴露范围线索 |
| WebRTC 候选 | 网页 + STUN/TURN 探针 | 记录 ICE 候选地址、类型 `host/srflx/relay`、协议、采集结束及错误状态。[7] | 零候选、超时或浏览器用 mDNS 隐藏地址不表示安全通过；relay 是中继地址，srflx 是服务器反射地址，不能混为同类。普通 STUN 回执不自动具备产品会话归属 | 提供另一传输路径的地址观测 |

“30 秒 5 次”只能基于真实完成的 30 秒观测生成。不能由一次点击或 1.5 秒前端加载动画伪造完成；样例原型中的值必须保持样例属性。

## IP 情报与环境线索

| 字段 | 采集端 | 采集方式 | 未知与限制 | 是否直接影响出口 |
| --- | --- | --- | --- | --- |
| ASN、网络组织、运营商 | 情报 API / 数据库 | 对探针实际观测到的 IP 查询 ASN、组织和供应商提供的 ISP 字段。[8] | ASN 持有组织、公司和终端宽带运营商不是同一概念；字段不要互相填充。未查询显示未查询 | 不改变出口，描述该 IP 所属网络 |
| IP 国家、城市、时区 | 情报 API / 数据库 | 保存每家供应商的地理字段、时间和可用精度半径。[8][9] | IP 地理库可能描述代理节点而非用户；城市可能缺失或不同。IP 时区不等于设备时区 | 不改变出口，提供地理线索 |
| 网络类型 / hosting | 情报 API / 数据库 | 使用供应商明确给出的托管、住宅、移动等字段。[8] | 不以 ASN 名称自行推断住宅/机房；不同库的定义与覆盖可能不同 | 不改变出口，提供分类线索 |
| VPN / Proxy / Tor / Relay | 情报 API / 数据库 | 分别保存供应商标签及命中时间，不合并成一个含糊评分。[8] | 查询失败、未覆盖和明确未识别必须区分。IP 被识别为 VPN 不证明本机 VPN 开关状态 | 不改变出口，提供信誉/用途线索 |
| 黑名单 | 情报 API / 合规 DNSBL 查询 | 按具体库名、分类和有效返回码记录命中；显示查询时间。[10] | Spamhaus `127.255.255.0/24` 是错误，不能当命中或未命中；不同名单的含义不可混为恶意。例如 PBL 策略名单不等于已发生滥用 | 不改变出口，提供库内记录 |
| 滥用记录 | 情报 API | 记录 AbuseIPDB 指定回溯窗口的报告数、最后报告时间、独立报告者数及其置信评分。[11] | “近 90 天 0 次报告”只表示该来源和窗口；查询失败不能显示 0。置信评分不是封号概率 | 不改变出口，提供历史记录 |
| 多库归属差异 | 情报 API / 数据库 | 只比较多家共同覆盖的国家/城市字段，保留供应商及更新时间。[9] | 某库无城市不能算城市冲突；国家差异和城市偏差分别呈现 | 不改变出口，提示数据不确定性 |
| 设备时区、UTC 偏移、语言、地区 | 网页 / Mac | 网页使用浏览器公开的国际化/语言接口；Mac 使用本机系统设置 API，分端记录 | 浏览器无法读取所有 Mac 地区设置；两端值不同不是 IP 泄露或封号证据 | 不改变 IP，只提供设备环境线索 |

## 官方来源

1. [Apple：NWPath](https://developer.apple.com/documentation/network/nwpath)——接口、网关、IPv4/IPv6 路径能力。
2. [Apple：NETunnelProviderManager 配置读取范围](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager/loadallfrompreferences(completionhandler:))——只读取调用 App 创建的配置；不能据此枚举全部第三方 VPN。
3. [Apple：Routing your VPN network traffic](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic)——目标路由、接口绑定与隧道路由的关系。
4. [Apple：Global Proxy Settings Constants](https://developer.apple.com/documentation/cfnetwork/global-proxy-settings-constants)——HTTP/HTTPS/SOCKS、PAC、自动发现与绕过字段，以及按 URL 取得代理决策的 API。
5. [curl：Proxy environment variables](https://github.com/curl/everything-curl/blob/master/usingcurl/proxies/env.md)——变量优先级、大小写与 NO_PROXY。
6. [IETF：RFC 7871，Client Subnet in DNS Queries](https://www.rfc-editor.org/info/rfc7871/)——ECS 的定义与边界。
7. [W3C：WebRTC](https://www.w3.org/TR/webrtc/)——ICE 候选类型、地址与隐私策略。
8. [IPinfo：可提供的 IP 情报字段](https://support.ipinfo.io/hc/en-us/articles/30792535299346-What-Information-Can-Your-API-Provide)与[数据概览](https://support.ipinfo.io/hc/en-us/articles/29430453523858-What-s-IP-Data)——地理、ASN、网络用途和隐私标签。
9. [MaxMind：Geolocation accuracy](https://support.maxmind.com/knowledge-base/articles/maxmind-geolocation-accuracy)——精度、覆盖和不同地理库的差异。
10. [Spamhaus：DNSBL 使用与返回码](https://www.spamhaus.org/faqs/dnsbl-usage/)——有效名单结果与查询错误必须区分。
11. [AbuseIPDB API v2](https://docs.abuseipdb.com/)——回溯窗口、报告数、最后报告时间和置信评分。

本轮已在用户授权下读取本机配置并查询实测公网IP归属；没有扫描端口、启用定位、修改代理或变更任何系统网络设置。系统配置保留在本地，归属供应商仅接收要查询的公网IP。

当前集成端点：[ipify](https://www.ipify.org/)（HTTPS出口）、[IPWho.is文档](https://ipwhois.io/documentation)（IP归属）。公共API有可用性和限额约束；失败按未知处理。
