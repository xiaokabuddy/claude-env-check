import { useEffect, useId, useRef, useState } from 'react';
import {
  ArrowClockwise,
  ArrowsLeftRight,
  CaretLeft,
  CaretRight,
  Check,
  ClockCounterClockwise,
  Copy,
  Desktop,
  GlobeHemisphereWest,
  ListMagnifyingGlass,
  Network,
  ShieldCheck,
  WarningCircle,
  X,
} from '@phosphor-icons/react';
import { createReport, formatCompactDate, formatReportTime, webRTCSummary } from './report';
import { runDetection, retryWebRTCProbe } from './probes';
import { evaluateRisk } from './risk';
import { getFieldVisual, getEgressVisual } from './status';
import { Status, CountryFlag, SectionTitle, FieldLabel, SourceLabel } from './ui';
import { ConnectionGraph } from './ConnectionGraph';
import { deviceDisplay, dnsDisplay, ipv6Display, networkTypeDisplay, purityDisplay, rtcDisplay, durationLabel } from './presentation';

function TextButton({ children, className = '', ...props }) {
  return (
    <button type="button" className={`text-button ${className}`} {...props}>
      <span>{children}</span>
      <CaretRight size={13} weight="bold" aria-hidden="true" />
    </button>
  );
}

function Dialog({ title, tabs, activeTab, onTabChange, children, onClose, wide = false }) {
  const dialog = useRef(null);
  const titleId = useId();
  useEffect(() => {
    dialog.current?.showModal();
  }, []);
  return (
    <dialog
      ref={dialog}
      className={wide ? 'wide-dialog' : ''}
      aria-labelledby={titleId}
      onCancel={onClose}
      onClose={onClose}
      onClick={event => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <header className="dialog-heading">
        <div className="dialog-title-group">
          <h2 id={titleId}>{title}</h2>
          {tabs && (
            <div className="dialog-tabs" role="tablist" aria-label={`${title}分页`}>
              {tabs.map(tab => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  className={`dialog-tab ${activeTab === tab.id ? 'active' : ''}`}
                  onClick={() => onTabChange(tab.id)}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          )}
        </div>
        <button type="button" className="icon-button" aria-label="关闭详情" onClick={onClose}>
          <X size={18} />
        </button>
      </header>
      <div className="dialog-body">{children}</div>
    </dialog>
  );
}

function KeyValues({ rows }) {
  return (
    <dl className="key-values">
      {rows.map(([label, value, className]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd className={className || ''}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function FieldStatusValue({ value, field, report, risk, mono = false, prefix, title, scanning = false }) {
  const flag = risk?.fields[field];
  const visual = report && field ? getFieldVisual(report, risk, field) : null;
  const content = (
    <>
      {prefix}
      <span className={`value-text ${mono ? 'mono' : ''}`} title={typeof value === 'string' ? value : undefined}>
        {value}
      </span>
    </>
  );
  if (flag && ['critical', 'warning'].includes(flag.level)) {
    return (
      <span className={`risk-inline risk-${flag.level}`} title={flag.reason}>
        <WarningCircle size={14} weight="fill" aria-hidden="true" />
        {content}
        {field === 'device.macRegion' && <span className="field-risk-label">需核实</span>}
      </span>
    );
  }
  return visual ? (
    <Status
      tone={report?.status === 'idle' && scanning ? 'info' : visual.tone}
      title={title || (report?.status === 'idle' ? (scanning ? '正在检测…' : '点击右上角「开始检测」') : `${value} · ${visual.label}`)}
    >
      {content}
    </Status>
  ) : content;
}

function ParameterList({ rows, report, risk }) {
  const fields = {
    黑名单: 'intelligence.blacklist',
    '近 90 天滥用举报': 'intelligence.abuse',
    'Proxy 标签': 'intelligence.proxy',
    'VPN 标签': 'intelligence.vpn',
    'Tor 出口': 'intelligence.tor',
  };
  return (
    <dl className="parameter-list">
      {rows.map(([label, value, tone]) => {
        const visual = fields[label] && report ? getFieldVisual(report, risk, fields[label]) : null;
        const unavailable = (!visual || visual.tone === 'neutral')
          && typeof value === 'string'
          && /^(未|待|查询失败|仅单一|来源未提供)/.test(value);
        return (
          <div key={label}>
            <dt title={label}><FieldLabel>{label}</FieldLabel></dt>
            <dd className={tone || ''} title={typeof value === 'string' ? value : undefined}>
              {unavailable ? (
                <Status badge>{value}</Status>
              ) : ['HTTP 代理', 'HTTPS 代理', 'SOCKS 代理', '自动代理 PAC'].includes(label) ? (
                <Status tone="info" badge>{value}</Status>
              ) : (
                <FieldStatusValue value={value} field={fields[label]} report={report} risk={risk} />
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

function SourceTable({ report, risk }) {
  return (
    <div className="table-scroll">
      <table className="source-table">
        <thead>
          <tr>
            <th>检测入口</th>
            <th>出口 IP</th>
            <th>归属地</th>
            <th>状态</th>
          </tr>
        </thead>
        <tbody>
          {report.sources.map(source => (
            <tr key={source.id}>
              <th scope="row" title={source.name}>
                <SourceLabel id={source.id}>{source.name}</SourceLabel>
              </th>
              <td>
                <FieldStatusValue value={source.ip || '未取得样本'} field={`source.${source.id}.ip`} report={report} risk={risk} mono />
              </td>
              <td>
                <FieldStatusValue
                  value={source.location || '未取得归属'}
                  prefix={<CountryFlag code={source.countryCode} />}
                  field={`source.${source.id}.location`}
                  report={report}
                  risk={risk}
                />
              </td>
              <td className="muted">
                {source.status === 'complete'
                  ? formatReportTime(source.date)
                  : report.status === 'idle'
                    ? '等待检测'
                    : (source.error || '未获取')}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Unified Dialog 1: Risk Score & IP Intelligence (zero nested dialogs) */
function RiskIntelligenceDialog({ report, risk, initialTab = 'risk', onClose }) {
  const [tab, setTab] = useState(initialTab);
  return (
    <Dialog
      title="评分与 IP 情报"
      tabs={[
        { id: 'risk', label: '评分依据' },
        { id: 'intel', label: 'IP 情报与来源' },
      ]}
      activeTab={tab}
      onTabChange={setTab}
      onClose={onClose}
      wide
    >
      {tab === 'risk' ? (
        <>
          <div className={`risk-detail-summary risk-${risk.level}`}>
            <strong>{risk.score ?? '—'}<small> / 100</small></strong>
            <div>
              <b>{risk.label}</b>
              <span>已评估 {risk.completed} / {risk.total} 项 · 规则 {risk.ruleVersion}</span>
            </div>
          </div>
          <p className="score-definition">产品自定规则分，越高越需关注；不是 Claude 官方评分或封号概率。</p>
          <div className="risk-findings">
            {risk.findings.map(finding => (
              <section key={finding.id} className={`risk-finding risk-${finding.level}`}>
                <div className="risk-finding-head">
                  <h3><WarningCircle size={16} weight="fill" aria-hidden="true" />{finding.label}</h3>
                  <strong className="risk-points">+{finding.points}</strong>
                </div>
                <p>{finding.reason}</p>
                {finding.evidence && <span className="risk-evidence">{finding.evidence}</span>}
                {finding.sourceUrl && (
                  <a href={finding.sourceUrl} target="_blank" rel="noreferrer">
                    查看政策依据 <CaretRight size={13} weight="bold" aria-hidden="true" />
                  </a>
                )}
              </section>
            ))}
          </div>
          {risk.findings.length === 0 && (
            <p className="score-definition">{risk.complete ? '未命中当前评估规则。' : '已检项暂未命中规则，仍需补全检测。'}</p>
          )}
          {risk.rawScore > 100 && <p className="score-definition">规则合计 {risk.rawScore} 分，按 100 分封顶。</p>}
          {risk.unknowns.length > 0 && (
            <section className="risk-pending">
              <h3>待补全 · {risk.unknowns.length} 项</h3>
              <div>{risk.unknowns.map(item => <span key={item.id}>{item.label}</span>)}</div>
            </section>
          )}
        </>
      ) : (
        <>
          <div className="detail-ip-bar">
            <div>
              <span className="browser-heading-label">当前浏览器出口</span>
              <div className="detail-ip mono">{report.sources[0].ip || '—'}</div>
            </div>
            <span className="country-value">
              <CountryFlag code={report.sources[0].countryCode} />
              <span>{report.status === 'idle' ? '尚未检测' : report.location}</span>
            </span>
          </div>
          <div className="parameter-details">
            <ParameterList rows={report.ipIntelligence} report={report} risk={risk} />
          </div>
          <section className="detail-section">
            <h3 className="detail-section-title">情报来源</h3>
            {report.intelligenceSources.length === 0 ? (
              <p className="score-definition">暂无已查询的归属来源记录。</p>
            ) : (
              <div className="source-list">
                {report.intelligenceSources.map(source => (
                  <section key={source.name}>
                    <h3>{source.name}</h3>
                    <div>
                      <span>{source.item}</span>
                      <strong>{source.value}</strong>
                    </div>
                  </section>
                ))}
              </div>
            )}
          </section>
          <div className="detail-time">记录时间 {formatCompactDate(report.date)}</div>
        </>
      )}
    </Dialog>
  );
}

/** Unified Dialog 2: Proxy Chain, Egress & Network Raw Data (zero nested dialogs) */
function DiagnosticsDataDialog({ report, risk, scanning, rtcBusy, onRetryRTC, onClose }) {
  const [tab, setTab] = useState('proxy');
  const ipv6Diag = report.ipv6Diagnostics;
  const rtcDiag = report.webRTCDiagnostics;
  const ipv6 = ipv6Display(report.ipv6, scanning, ipv6Diag);
  const rtc = rtcBusy
    ? { label: '正在检测…', detail: '正在等待浏览器返回公网 IP' }
    : rtcDisplay(report.webRTC, scanning, rtcDiag);
  const rtcReading = rtcBusy || (scanning && report.status === 'idle');
  const ipv6Reading = scanning && report.status === 'idle';
  const rtcReason = ({
    ice_complete: '浏览器已结束检测',
    timeout: '等待超时',
    unsupported: '浏览器不支持',
    setup_failed: '浏览器未能完成检测',
  })[report.webRTC?.termination] || '—';
  const nativeIPv6Text = !ipv6Diag?.nativeProbe
    ? '未读取'
    : ipv6Diag.nativeProbe.status === 'complete'
      ? ipv6Diag.nativeProbe.ip
      : ({
          timeout: '连接超时',
          dns_failed: 'DNS 未解析到 IPv6',
          connect_failed: '无法建立 IPv6 连接',
          connection_closed: '连接被代理或对端中断',
          no_route: '无 IPv6 路由',
          tls_failed: ipv6Diag.proxyConfigured ? '握手中断（代理或节点未转发 IPv6）' : 'TLS 握手失败',
          http_error: `HTTP ${ipv6Diag.nativeProbe.httpStatus || '异常'}`,
          invalid_response: '响应无效',
        }[ipv6Diag.nativeProbe.reason] || '连接失败');
  const nativeStunText = !rtcDiag?.nativeStun
    ? '未读取'
    : ({
        complete: rtcDiag.nativeStun.hasPublicAddress ? '可达（收到公网映射）' : '可达',
        timeout: '无回复（UDP 超时）',
        dns_failed: '域名解析失败',
        network_error: 'UDP 发送失败',
        cancelled: '已取消',
      }[rtcDiag.nativeStun.status] || '未读取');
  const proxyUdpText = rtcDiag?.proxyUdpEnabled === true
    ? '已开启'
    : rtcDiag?.proxyUdpEnabled === false
      ? `未开启${rtcDiag.udpDisabledNodes?.length ? `（${rtcDiag.udpDisabledNodes.join('、')}）` : ''}`
      : '未读取';

  return (
    <Dialog
      title="链路与网络数据"
      tabs={[
        { id: 'proxy', label: '三入口与代理配置' },
        { id: 'network', label: 'DNS / IPv6 / WebRTC' },
      ]}
      activeTab={tab}
      onTabChange={setTab}
      onClose={onClose}
      wide
    >
      {tab === 'proxy' ? (
        <>
          <section className="detail-section first">
            <h3 className="detail-section-title">三入口实测出口（IPv4）</h3>
            <SourceTable report={report} risk={risk} />
          </section>

          <section className="detail-section">
            <h3 className="detail-section-title">默认代理节点（配置参考）</h3>
            {report.proxyChain?.status === 'complete' ? (
              <>
                <ol className="chain-node-list">
                  {report.proxyChain.nodes.map((node, index, list) => (
                    <li key={`${node.name}-${index}`}>
                      <span className="chain-node-number">{index + 1}</span>
                      <strong>{node.name}</strong>
                      {list.length >= 2 && (
                        <span className="chain-node-role">{index === list.length - 1 ? '落地节点' : '前置中转'}</span>
                      )}
                      <span className="chain-node-type">{node.type}</span>
                    </li>
                  ))}
                </ol>
                <KeyValues
                  rows={[
                    ['代理软件', report.proxyChain.client],
                    ['配置规则', `${report.proxyChain.rule?.type || '默认规则'} → ${report.proxyChain.rule?.target || '—'}`],
                    ['读取时间', formatReportTime(report.proxyChain.checkedAt), 'mono'],
                  ]}
                />
                <p className="chain-evidence-note">以上为代理软件默认规则配置的节点顺序，各入口实际经过的中间节点尚未验证。</p>
              </>
            ) : (
              <KeyValues
                rows={[
                  [
                    '节点信息',
                    report.status === 'idle'
                      ? (scanning ? '正在读取代理节点…' : '开始检测后读取')
                      : (report.proxyChain?.error || '未能读取代理软件的节点信息'),
                    'muted',
                  ],
                ]}
              />
            )}
          </section>

          <section className="detail-section">
            <h3 className="detail-section-title">系统连接与代理配置</h3>
            <div className="parameter-details">
              <ParameterList rows={report.connection} report={report} risk={risk} />
            </div>
          </section>

          <section className="detail-section">
            <h3 className="detail-section-title">检测进程代理环境变量</h3>
            <div className="parameter-details">
              <ParameterList rows={report.terminalProxy} report={report} risk={risk} />
            </div>
          </section>
        </>
      ) : (
        <>
          <section className="detail-section first">
            <h3 className="detail-section-title">系统 DNS 配置</h3>
            <KeyValues
              rows={[
                ['状态', dnsDisplay(report, scanning).available ? '已读取系统 DNS 配置' : dnsDisplay(report, scanning).label, 'muted'],
                ['检测时间', formatReportTime(report.date), 'mono'],
              ]}
            />
            {report.dnsResolvers.length > 0 && (
              <div className="resolver-list">
                {report.dnsResolvers.map(resolver => (
                  <div key={resolver.ip}>
                    <span className="mono">{resolver.ip}</span>
                    <span className="muted">{resolver.name}</span>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="detail-section">
            <h3 className="detail-section-title">IPv6 探测</h3>
            <div className="probe-result">
              <Status tone={ipv6Reading ? 'info' : ipv6.available ? 'info' : 'neutral'}>{ipv6.label}</Status>
              <p>{ipv6.detail}</p>
            </div>
            <KeyValues
              rows={[
                ['检测服务', report.ipv6?.target || '—', 'mono'],
                ['检测用时', ipv6Reading ? '检测中' : durationLabel(report.ipv6?.durationMs), 'mono'],
                ['检测时间', ipv6Reading ? '检测中' : formatReportTime(report.ipv6?.date), 'mono'],
                ['本机公网 IPv6', ipv6Diag?.hasPublicAddress === true ? '有' : ipv6Diag?.hasPublicAddress === false ? '无' : '未读取'],
                ['IPv6 默认路由', ipv6Diag ? (ipv6Diag.defaultRoute || '无') : '未读取', ipv6Diag?.defaultRoute ? 'mono' : 'muted'],
                ['代理 IPv6 开关', ipv6Diag?.proxyIPv6Enabled === true ? '已开启' : ipv6Diag?.proxyIPv6Enabled === false ? '已关闭' : '未读取'],
                ['本机原生探测', nativeIPv6Text, ipv6Diag?.nativeProbe?.status === 'complete' ? 'mono' : 'muted'],
              ]}
            />
          </section>

          <section className="detail-section">
            <div className="detail-section-head">
              <h3 className="detail-section-title">WebRTC 探测</h3>
              <button
                type="button"
                className="secondary-button compact-btn"
                disabled={scanning || rtcBusy || report.status === 'idle'}
                onClick={onRetryRTC}
              >
                <ArrowClockwise size={13} className={rtcBusy ? 'spinning' : ''} aria-hidden="true" />
                <span>{rtcBusy ? '检测中…' : '重新检测 WebRTC'}</span>
              </button>
            </div>
            <div className="probe-result">
              <Status tone={rtcReading ? 'info' : rtc.available ? 'info' : 'neutral'}>{rtc.label}</Status>
              <p>{rtc.detail}</p>
            </div>
            <KeyValues
              rows={[
                ['STUN 服务', report.webRTC?.target || '—', 'mono'],
                ['检测用时', rtcReading ? '检测中' : durationLabel(report.webRTC?.durationMs), 'mono'],
                ['本地 / 公网候选', rtcReading ? '—' : `${report.webRTC?.hostCandidateCount ?? '—'} / ${report.webRTC?.publicCandidateCount ?? report.webRTC?.candidates?.length ?? '—'}`, 'mono'],
                ['浏览器结束原因', rtcReading ? '正在等待结果' : rtcReason],
                ['代理节点 UDP', proxyUdpText],
                ['本机 UDP STUN', nativeStunText],
                ...(report.webRTC?.iceErrorCodes?.length ? [['ICE 错误码', report.webRTC.iceErrorCodes.join(', '), 'mono']] : []),
              ]}
            />
            {!rtcReading && report.webRTC?.candidates?.length > 0 && (
              <div className="resolver-list">
                {report.webRTC.candidates.map((candidate, index) => (
                  <div key={`${candidate.address}-${index}`}>
                    <span className="mono">{candidate.address}</span>
                    <span className="muted">
                      {candidate.type === 'srflx' ? 'STUN 反射地址' : candidate.type === 'relay' ? '中继地址' : '本地候选'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="detail-section">
            <h3 className="detail-section-title">浏览器 HTTPS 抽样指标</h3>
            <KeyValues
              rows={[
                ['检测目标', report.target, 'mono'],
                ['UTC 偏移', report.utcOffset, 'mono'],
                ...report.networkMetrics,
              ]}
            />
          </section>
        </>
      )}
    </Dialog>
  );
}

function RiskScore({ risk, idle, scanning }) {
  const statusText = idle ? (scanning ? '检测中' : '等待检测') : risk.label;
  return (
    <section className={`risk-score risk-${risk.level}`} aria-labelledby="risk-score-heading">
      <div className="risk-score-heading">
        <h2 id="risk-score-heading">
          <ShieldCheck size={15} weight="duotone" aria-hidden="true" />
          <span>环境风险指数</span>
        </h2>
        <span className="score-status">{statusText}</span>
      </div>
      <div className="score-number">
        <strong className={risk.score === null ? 'is-empty' : ''}>{risk.score ?? '—'}</strong>
        <span className="mono">/ 100</span>
      </div>
      <div
        className="risk-meter"
        role={risk.score === null ? undefined : 'meter'}
        aria-label="环境风险指数，越高越需关注"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={risk.score ?? undefined}
        aria-valuetext={risk.score === null ? '尚未评估' : `${risk.score}，${risk.label}`}
      >
        <span style={{ width: `${risk.score ?? 0}%` }} />
      </div>

      {!idle && risk.findings.length > 0 ? (
        <ul className="risk-summary-list" aria-label="命中的关注项">
          {risk.findings.map(finding => (
            <li key={finding.id} className={`risk-summary-item risk-${finding.level}`}>
              <WarningCircle size={13} weight="fill" aria-hidden="true" />
              <span className="risk-summary-label">{finding.label}</span>
              {finding.points > 0 && <span className="risk-summary-pts mono">+{finding.points}</span>}
            </li>
          ))}
        </ul>
      ) : (
        <div className="score-coverage">
          <span>{idle ? (scanning ? '正在检查你的网络…' : '检测后查看评分') : risk.complete ? '未发现规则命中' : '已检项暂未发现异常'}</span>
        </div>
      )}

      {!idle && (
        <div className="score-meta">
          <span>已评估 {risk.completed}/{risk.total} 项</span>
          {risk.unknowns.length > 0 && <span>{risk.unknowns.length} 项待补全</span>}
        </div>
      )}
    </section>
  );
}

function Sidebar({ report, risk, scanning, copied, historyCount, historyActive, onOpenRiskIntel, onCopy, onHistory }) {
  const idle = report.status === 'idle';
  const waiting = scanning ? '正在检测…' : '等待检测';
  const web = report.sources[0];
  const netType = networkTypeDisplay(report.networkType, report, scanning);
  const purity = purityDisplay(report.ipPurity, report, scanning);
  const asnOrg = idle
    ? waiting
    : [web.asn, web.organization].filter(Boolean).join(' · ') || '未获取到';

  return (
    <aside className="ip-sidebar" aria-label="当前 IP 信息">
      <div className="sidebar-content">
        <section className="sidebar-identity">
          <h2>当前公网 IP</h2>
          <div className="sidebar-address">
            <span className={`mono ${web.ip ? '' : 'ip-placeholder'}`}>
              {web.ip || '—'}
            </span>
            <button
              type="button"
              className={`icon-button copy-button ${copied ? 'copied' : ''}`}
              aria-label="复制 IP 地址"
              title="复制 IP 地址"
              onClick={onCopy}
              disabled={!web.ip}
            >
              {copied ? <Check size={15} weight="bold" /> : <Copy size={15} />}
            </button>
          </div>
        </section>

        <RiskScore risk={risk} idle={idle} scanning={scanning} />

        <dl className="sidebar-facts">
          <div>
            <dt>归属地</dt>
            <dd title={idle ? undefined : report.location}>
              <span className={`country-value ${idle ? 'muted' : ''}`}>
                <CountryFlag code={web.countryCode} />
                <span>{idle ? waiting : report.location}</span>
              </span>
            </dd>
          </div>
          <div>
            <dt>网络类型</dt>
            <dd title={netType.detail}>
              <Status tone={netType.tone} badge>{netType.label}</Status>
            </dd>
          </div>
          <div>
            <dt>IP 纯净度</dt>
            <dd title={purity.detail}>
              <Status tone={purity.tone} badge>{purity.label}</Status>
            </dd>
          </div>
          <div>
            <dt>运营商</dt>
            <dd className={(!web.asn && !web.organization) || idle ? 'muted' : ''} title={asnOrg}>
              <span className="value-text">{asnOrg}</span>
            </dd>
          </div>
        </dl>

        <TextButton className="sidebar-sources-link" onClick={() => onOpenRiskIntel('risk')}>
          评分与 IP 情报
        </TextButton>
      </div>

      <footer className="sidebar-footer">
        <time dateTime={report.date || undefined}>
          {report.status === 'idle' ? '尚未检测' : formatCompactDate(report.date)}
        </time>
        <button
          type="button"
          className="secondary-button history-button"
          aria-current={historyActive ? 'page' : undefined}
          onClick={onHistory}
        >
          <ClockCounterClockwise size={15} aria-hidden="true" />
          <span>检测记录</span>
          {historyCount > 0 && <span className="history-count-pill mono">{historyCount}</span>}
        </button>
      </footer>
    </aside>
  );
}

function Overview({ report, risk, scanning, scanPhase, rtcBusy, onOpenDiagnostics, onRetryRTC }) {
  const egress = getEgressVisual(report, risk);
  const idle = report.status === 'idle';
  const dns = dnsDisplay(report, scanning);
  const ipv6 = ipv6Display(report.ipv6, scanning, report.ipv6Diagnostics);
  const rtc = rtcDisplay(report.webRTC, scanning, report.webRTCDiagnostics);
  const environmentValue = value => deviceDisplay(value, report, scanning);

  return (
    <div className="overview-layout">
      <div className="overview-header">
        <div className="content-heading">
          <h1>环境检测</h1>
          {scanning ? (
            <span className="scan-progress" role="status">
              <ArrowClockwise size={13} className="spinning" aria-hidden="true" />
              <span>{idle ? (scanPhase || '正在检测…') : '正在重新检测 · 当前为上次结果'}</span>
            </span>
          ) : (
            <Status tone={report.sources[0].status === 'complete' ? 'success' : 'neutral'} badge>
              {report.sources[0].status === 'complete' ? '浏览器已连接' : idle ? '尚未开始' : '浏览器检测未完成'}
            </Status>
          )}
        </div>
        <button type="button" className="secondary-button diagnostics-trigger" onClick={onOpenDiagnostics}>
          <ListMagnifyingGlass size={14} aria-hidden="true" />
          <span>链路与网络数据</span>
        </button>
      </div>

      <section className="dashboard-card chain-card" aria-labelledby="chain-heading">
        <div className="section-heading">
          <SectionTitle id="chain-heading" icon={ArrowsLeftRight} tone="blue">代理链路</SectionTitle>
          <Status tone={idle && scanning ? 'info' : egress.tone} badge>
            {idle ? (scanning ? '正在检测…' : '等待检测') : egress.label === '待对照' ? '出口暂无法对照' : egress.label}
          </Status>
          <span className="chain-legend">
            <i aria-hidden="true" />
            <span>虚线为配置参考，右侧 IP 为实测结果</span>
          </span>
        </div>
        <ConnectionGraph report={report} risk={risk} scanning={scanning} />
      </section>

      <div className="overview-essential-grid">
        <section className="device-environment dashboard-card" aria-labelledby="environment-heading">
          <div className="section-heading">
            <SectionTitle id="environment-heading" icon={Desktop} tone="blue">设备环境</SectionTitle>
            {report.ipTimeZone && (
              <span className="section-meta">
                对照 IP 时区 <code className="mono">{report.ipTimeZone}</code>
              </span>
            )}
          </div>
          <div className="table-scroll">
            <table className="environment-table">
              <colgroup>
                <col />
                <col />
                <col />
              </colgroup>
              <thead>
                <tr>
                  <th>项目</th>
                  <th><SourceLabel id="web">浏览器</SourceLabel></th>
                  <th><SourceLabel id="mac">这台 Mac</SourceLabel></th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row"><FieldLabel>时区</FieldLabel></th>
                  <td>
                    <FieldStatusValue value={environmentValue(report.browserTimeZone)} field="device.browserTimeZone" report={report} risk={risk} scanning={scanning} mono />
                  </td>
                  <td>
                    <FieldStatusValue value={environmentValue(report.macTimeZone)} field="device.macTimeZone" report={report} risk={risk} scanning={scanning} mono />
                  </td>
                </tr>
                <tr>
                  <th scope="row"><FieldLabel>语言</FieldLabel></th>
                  <td title={environmentValue(report.language)} className={idle ? 'muted' : ''}>{environmentValue(report.language)}</td>
                  <td title={environmentValue(report.macLanguage)} className={idle ? 'muted' : ''}>{environmentValue(report.macLanguage)}</td>
                </tr>
                <tr>
                  <th scope="row"><FieldLabel>地区设置</FieldLabel></th>
                  <td className="muted" title="浏览器不提供独立的系统地区设置">—</td>
                  <td className={risk.fields['device.macRegion']?.level === 'critical' ? 'flagged-cell' : ''}>
                    <FieldStatusValue
                      value={environmentValue(report.region)}
                      prefix={<CountryFlag code={report.regionCode} />}
                      field="device.macRegion"
                      report={report}
                      risk={risk}
                      scanning={scanning}
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="network-section dashboard-card" aria-labelledby="network-heading">
          <div className="section-heading">
            <SectionTitle id="network-heading" icon={Network} tone="mint">网络检查</SectionTitle>
          </div>
          <div className="network-rows">
            <div className="network-head" aria-hidden="true">
              <span>检测项</span>
              <span>观测结果</span>
              <span>状态 / 操作</span>
            </div>
            <div className="network-row">
              <FieldLabel>系统 DNS</FieldLabel>
              <Status tone={dns.available || dns.busy ? 'info' : 'neutral'} title={dns.detail}>
                <span className={`value-text ${dns.available ? 'mono' : ''}`}>{dns.label}</span>
              </Status>
              <span className="network-meta">
                {dns.available ? `${report.dnsResolvers.length} 个配置` : '—'}
              </span>
            </div>
            <div className="network-row">
              <FieldLabel>IPv6</FieldLabel>
              <FieldStatusValue value={ipv6.label} title={ipv6.detail} field="network.ipv6" report={report} risk={risk} scanning={scanning} mono={ipv6.available} />
              <span className="network-meta mono">
                {idle || scanning ? '—' : durationLabel(report.ipv6?.durationMs)}
              </span>
            </div>
            <div className="network-row">
              <FieldLabel>WebRTC</FieldLabel>
              <span className="rtc-status" aria-live="polite">
                {rtcBusy ? (
                  <Status tone="info">正在检测…</Status>
                ) : (
                  <FieldStatusValue value={rtc.label} title={rtc.detail} field="network.webrtc" report={report} risk={risk} scanning={scanning} mono={rtc.available} />
                )}
              </span>
              <button
                type="button"
                className="inline-retry-button"
                disabled={scanning || rtcBusy || idle}
                onClick={onRetryRTC}
                title="单独重新检测 WebRTC"
              >
                <ArrowClockwise size={12} className={rtcBusy ? 'spinning' : ''} aria-hidden="true" />
                <span>{rtcBusy ? '检测中' : '重测'}</span>
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

function History({ reports, scanning, onView, onBack }) {
  return (
    <div className="history-view">
      <div className="content-heading history-heading">
        <div className="history-title">
          <h1>检测记录</h1>
          <span className="record-count">{reports.length} 条记录</span>
        </div>
        <button type="button" className="text-button history-back" onClick={onBack}>
          <CaretLeft size={14} weight="bold" aria-hidden="true" />
          <span>返回总览</span>
        </button>
      </div>
      <div className="history-list">
        {reports.length === 0 && (
          <div className="empty-history">
            <ClockCounterClockwise size={24} weight="duotone" aria-hidden="true" />
            <p>暂无检测记录</p>
            <span>完成一次检测后，本次会话的记录会显示在这里（最多保留 12 条）。</span>
          </div>
        )}
        {reports.map(report => {
          const risk = evaluateRisk(report);
          return (
            <article className="history-row" key={report.id}>
              <div className="history-meta">
                <span className="history-ip mono">{report.sources[0].ip || '—'}</span>
                <time>{formatCompactDate(report.date)}</time>
              </div>
              <span className={`history-result risk-${risk.level}`}>
                <i className="status-dot" aria-hidden="true" />
                {risk.score === null ? '待评估' : `${risk.score} 分 · ${risk.label}`}
              </span>
              <div className="history-actions">
                <TextButton disabled={scanning} onClick={() => onView(report)}>查看</TextButton>
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}

export function App() {
  const [report, setReport] = useState(() => createReport());
  const risk = evaluateRisk(report);
  const [reports, setReports] = useState([]);
  const [view, setView] = useState('overview');
  const [scanning, setScanning] = useState(false);
  const [scanPhase, setScanPhase] = useState('');
  const [rtcBusy, setRtcBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [dialog, setDialog] = useState(null); // null | { kind: 'risk-intel', tab } | { kind: 'diagnostics' }
  const [toast, setToast] = useState('');
  const scanController = useRef(null);
  const rtcController = useRef(null);
  const toastTimer = useRef(null);
  const copyTimer = useRef(null);
  const mainContent = useRef(null);

  useEffect(
    () => () => {
      scanController.current?.abort();
      rtcController.current?.abort();
      clearTimeout(toastTimer.current);
      clearTimeout(copyTimer.current);
    },
    [],
  );

  const notify = message => {
    clearTimeout(toastTimer.current);
    setToast(message);
    toastTimer.current = setTimeout(() => setToast(''), 3500);
  };

  const runScan = async () => {
    if (scanController.current) {
      scanController.current.abort();
      scanController.current = null;
      setScanning(false);
      setScanPhase('');
      notify('已取消检测');
      return;
    }
    rtcController.current?.abort();
    rtcController.current = null;
    setRtcBusy(false);
    const controller = new AbortController();
    scanController.current = controller;
    setScanning(true);
    setScanPhase('连接本机检测…');
    try {
      const next = await runDetection({
        signal: controller.signal,
        onPhase: phase => {
          if (!controller.signal.aborted) setScanPhase(phase);
        },
      });
      if (controller.signal.aborted) return;
      setReport(next);
      setReports(previous => [next, ...previous].slice(0, 12));
      notify(next.sources.every(source => source.status === 'complete') ? '检测完成' : '检测完成，部分项目未获取到结果');
    } catch {
      if (!controller.signal.aborted) notify('检测未完成，请重试');
    } finally {
      if (scanController.current === controller) {
        scanController.current = null;
        setScanning(false);
        setScanPhase('');
      }
    }
  };

  const retryRTC = async () => {
    if (rtcController.current || scanning) return;
    const controller = new AbortController();
    rtcController.current = controller;
    setRtcBusy(true);
    const reportId = report.id;
    try {
      const result = await retryWebRTCProbe({ signal: controller.signal, sessionId: report.sessionId });
      if (controller.signal.aborted) return;
      const update = previous => (previous.id === reportId ? { ...previous, webRTC: result, webRTCSummary: webRTCSummary(result, previous.webRTCDiagnostics) } : previous);
      setReport(update);
      setReports(previous => previous.map(update));
      notify(webRTCSummary(result, report.webRTCDiagnostics));
    } catch {
      if (!controller.signal.aborted) notify('WebRTC 检测未完成，请重试');
    } finally {
      if (rtcController.current === controller) {
        rtcController.current = null;
        setRtcBusy(false);
      }
    }
  };

  const copyIP = async () => {
    if (!report.sources[0].ip) return;
    try {
      await navigator.clipboard.writeText(report.sources[0].ip);
      clearTimeout(copyTimer.current);
      setCopied(true);
      copyTimer.current = setTimeout(() => setCopied(false), 1800);
      notify('IP 已复制');
    } catch {
      notify('复制失败，请选择 IP 地址复制');
    }
  };

  const navigate = next => {
    setView(next);
    mainContent.current?.scrollTo({ top: 0 });
    if (window.matchMedia('(max-width: 720px)').matches) mainContent.current?.scrollIntoView({ block: 'start' });
    mainContent.current?.focus({ preventScroll: true });
  };

  return (
    <main className="app-window" aria-label="IP 检测客户端">
      <header className="app-toolbar">
        <div className="app-identity">
          <span className="brand-mark" aria-hidden="true">
            <GlobeHemisphereWest size={15} weight="duotone" />
          </span>
          <strong className="brand">IP 检测</strong>
        </div>
        <button type="button" className={`primary-button ${scanning ? 'is-scanning' : ''}`} onClick={runScan}>
          {scanning ? <X size={15} weight="bold" aria-hidden="true" /> : <ArrowClockwise size={15} weight="bold" aria-hidden="true" />}
          <span>{scanning ? '取消检测' : reports.length ? '重新检测' : '开始检测'}</span>
        </button>
      </header>

      <div className="app-layout">
        <Sidebar
          report={report}
          risk={risk}
          scanning={scanning}
          copied={copied}
          historyCount={reports.length}
          historyActive={view === 'history'}
          onOpenRiskIntel={tab => setDialog({ kind: 'risk-intel', tab })}
          onCopy={copyIP}
          onHistory={() => navigate(view === 'history' ? 'overview' : 'history')}
        />
        <div
          className="main-content"
          data-view={view}
          ref={mainContent}
          tabIndex={-1}
          aria-label={view === 'history' ? '检测记录' : '环境检测'}
          aria-busy={scanning}
        >
          {view === 'overview' ? (
            <Overview
              report={report}
              risk={risk}
              scanning={scanning}
              scanPhase={scanPhase}
              rtcBusy={rtcBusy}
              onOpenDiagnostics={() => setDialog({ kind: 'diagnostics' })}
              onRetryRTC={retryRTC}
            />
          ) : (
            <History
              reports={reports}
              scanning={scanning}
              onBack={() => navigate('overview')}
              onView={selected => {
                setReport(selected);
                navigate('overview');
              }}
            />
          )}
        </div>
      </div>

      {dialog?.kind === 'risk-intel' && (
        <RiskIntelligenceDialog
          report={report}
          risk={risk}
          initialTab={dialog.tab}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === 'diagnostics' && (
        <DiagnosticsDataDialog
          report={report}
          risk={risk}
          scanning={scanning}
          rtcBusy={rtcBusy}
          onRetryRTC={retryRTC}
          onClose={() => setDialog(null)}
        />
      )}
      {toast && <div className="toast" role="status">{toast}</div>}
    </main>
  );
}
