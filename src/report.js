import { ipv6Display, purityDisplay, rtcDisplay } from './presentation.js';

const timeFormatter = new Intl.DateTimeFormat('zh-CN', {
  hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});
const compactFormatter = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});
const PENDING = '未检测';
const UNKNOWN = '未取得样本';
const SOURCE_NAMES = { web: '浏览器', mac: 'Mac 系统请求', terminal: '检测进程（curl）' };
const CONNECTION_FIELDS = ['网络接入', '物理接口', '隧道接口', 'IPv4 默认路由', 'HTTP 代理', 'HTTPS 代理', 'SOCKS 代理', '自动代理 PAC', '自动代理发现', '代理绕过'];
const PROXY_FIELDS = ['http_proxy', 'https_proxy', 'ALL_PROXY', 'NO_PROXY'];

export function formatReportTime(iso) {
  return Number.isFinite(Date.parse(iso)) ? timeFormatter.format(new Date(iso)) : '—';
}

export function formatCompactDate(iso) {
  if (!Number.isFinite(Date.parse(iso))) return '—';
  const { year, month, day, hour, minute } = Object.fromEntries(compactFormatter.formatToParts(new Date(iso)).map(({ type, value }) => [type, value]));
  return `${year}-${month}-${day} ${hour}:${minute}`;
}

export function webRTCSummary(rtc, diagnostics = null) {
  return rtcDisplay(rtc, false, diagnostics).label;
}

function unknownRows(fields, value = PENDING) { return fields.map(label => [label, value, 'muted']); }

export function createReport() {
  return {
    id: globalThis.crypto.randomUUID(), date: null, status: 'idle', scanStatus: 'idle', demo: false,
    target: 'https://api.ipify.org?format=json', addressFamily: 'IPv4',
    sources: Object.entries(SOURCE_NAMES).map(([id, name]) => ({ id, name, status: 'pending', ip: '', location: PENDING })),
    dns: 'pending', dnsResolvers: [], dnsSummary: PENDING, dnsStatus: 'pending',
    webRTC: { status: 'pending', candidates: [] }, webRTCSummary: PENDING, ipv6: { status: 'pending' },
    ipv6Diagnostics: null, webRTCDiagnostics: null,
    timeZone: '', browserTimeZone: '', macTimeZone: '', utcOffset: PENDING, browserUtcOffset: PENDING, macUtcOffset: PENDING,
    language: PENDING, macLanguage: PENDING, region: PENDING, regionCode: '',
    location: PENDING, ipTimeZone: '', networkType: PENDING, networkTypeSource: '', ipPurity: null, geoConsensus: null, reputation: '未查询',
    connection: unknownRows(CONNECTION_FIELDS), terminalProxy: unknownRows(PROXY_FIELDS),
    proxyChain: { status: 'pending', nodes: [] },
    networkMetrics: unknownRows(['IPv6 出口', 'HTTPS 往返延迟', 'HTTPS 请求成功数', '出口短时观测']),
    ipIntelligence: unknownRows(['网络类型', 'IP 纯净度', 'ASN', '运营商 / 组织', 'IP 归属时区', '多库归属对照', 'Proxy 标签', 'VPN 标签', 'Tor 出口', '黑名单', '近 90 天滥用举报', '最近举报时间'], '未查询'),
    intelligenceSources: [], riskSignals: {}, errors: [],
  };
}

function geoRecord(intelligence, ip) {
  const records = intelligence?.records || intelligence?.results || [];
  return records.find(record => record.ip === ip && record.status === 'complete') || null;
}

function geoQueryFailed(intelligence, ip) {
  if (!ip) return false;
  const records = intelligence?.records || intelligence?.results || [];
  return records.some(record => record.ip === ip && record.status === 'failed')
    || (!records.length && Boolean(intelligence?.errors?.length));
}

function localizedCountry(code, fallback) {
  if (code === 'CN') return '中国大陆';
  if (typeof code !== 'string' || !/^[A-Z]{2}$/.test(code)) return fallback || '';
  try { return new Intl.DisplayNames(['zh-CN'], { type: 'region' }).of(code); }
  catch { return fallback || code; }
}

function applyGeo(sample, intelligence) {
  if (!sample || sample.status !== 'complete' || !sample.ip) return { ...sample, ip: '', location: UNKNOWN, countryCode: '' };
  const geo = geoRecord(intelligence, sample.ip);
  if (!geo) return { ...sample, location: geoQueryFailed(intelligence, sample.ip) ? '归属查询失败' : '归属地未查询', countryCode: '' };
  const country = localizedCountry(geo.countryCode, geo.country);
  return {
    ...sample, countryCode: geo.countryCode || '',
    location: [country, geo.city].filter(Boolean).join(' · ') || geo.location || '归属地未知',
    geoSource: geo.source, geoSourceUrl: geo.sourceUrl, geoDate: geo.date,
    timeZone: geo.timeZone, asn: geo.asn, organization: geo.organization,
  };
}

function observedRows(rows, fallbackFields) {
  return Array.isArray(rows) && rows.length ? rows : unknownRows(fallbackFields, '未读取');
}

export function enrichWebRTC(rawRTC, intelligence) {
  const rtc = rawRTC || { status: 'incomplete', candidates: [] };
  return {
    ...rtc,
    candidates: (rtc.candidates || []).map(candidate => {
      const geo = geoRecord(intelligence, candidate.address);
      return {
        ...candidate,
        countryCode: geo?.countryCode || '',
        location: geo ? [localizedCountry(geo.countryCode, geo.country), geo.city].filter(Boolean).join(' · ') : '',
        geoSource: geo?.source,
        geo: geo
          ? { status: 'complete', ip: candidate.address, countryCode: geo.countryCode || '', source: geo.source, sourceUrl: geo.sourceUrl }
          : { status: 'unknown' },
      };
    }),
  };
}

/** Build solely from observations. No sample values or safe defaults fill gaps. */
export function buildReport({ browser = {}, native = {}, intelligence = {} } = {}) {
  const report = createReport();
  const device = native.device || {};
  const sources = ['web', 'mac', 'terminal'].map(id => {
    const observed = id === 'web' ? browser.source : native.sources?.find(item => item.id === id);
    return applyGeo({ id, status: 'failed', ...observed, name: SOURCE_NAMES[id] }, intelligence);
  });
  const web = sources[0];
  const geo = geoRecord(intelligence, web.ip);
  const samples = browser.samples || [];
  const successful = samples.filter(sample => sample.status === 'complete' && sample.ip);
  const durations = successful.map(sample => sample.durationMs).filter(Number.isFinite).sort((a, b) => a - b);
  const middle = Math.floor(durations.length / 2);
  const medianMs = durations.length ? durations.length % 2 ? durations[middle] : (durations[middle - 1] + durations[middle]) / 2 : null;
  const dnsResolvers = native.dnsResolvers || native.dns?.resolvers || [];
  const dnsStatus = native.dnsStatus || native.dns?.status || 'unavailable';
  const dnsSummary = dnsStatus === 'configured' ? `系统配置 · ${dnsResolvers.length} 个地址` : '系统 DNS 未读取';
  const ipv6 = applyGeo(browser.ipv6 || { status: 'failed' }, intelligence);
  const rtc = enrichWebRTC(browser.webRTC, intelligence);
  const records = intelligence.records || intelligence.results || [];
  const queriedGeo = records.filter(record => record.ip === web.ip);
  const geoUnavailable = geoQueryFailed(intelligence, web.ip) ? '查询失败' : '未查询';
  const consensus = geo?.geoConsensus || null;
  const consensusText = consensus && consensus.sourceCount > 1
    ? consensus.consistent
      ? `${consensus.sourceCount} 源一致（${localizedCountry(consensus.countries[0])}）`
      : `多源存在差异（${consensus.countries.map(c => localizedCountry(c) || c).join(' / ')}）`
    : queriedGeo.filter(record => record.status === 'complete').length > 1
      ? '已取得多源数据'
      : geo ? '仅单一来源' : geoUnavailable;
  const privacy = geo?.privacy?.status === 'complete'
    && ['vpn', 'proxy', 'tor'].every(key => typeof geo.privacy[key] === 'boolean')
    ? geo.privacy
    : null;
  const riskSignals = privacy ? { privacy } : {};
  const purity = geo?.purity || null;
  const purityInfo = purityDisplay(purity, { status: 'complete' });
  const purityDetailText = purity && Number.isInteger(purity.score)
    ? `${purityInfo.label}${purity.sources?.length ? `（${purity.sources.map(s => `${s.name} ${s.score}`).join(' / ')}）` : ''}${Number.isInteger(purity.subnetDevices) && purity.subnetDevices > 0 ? ` · 同网段代理设备 ${purity.subnetDevices}` : ''}`
    : (geo ? '来源未提供' : geoUnavailable);

  const sourceResults = consensus?.sources?.length
    ? [
        ...consensus.sources.map(src => ({
          name: src.name, item: '归属地',
          value: [localizedCountry(src.countryCode), src.city].filter(Boolean).join(' · ') || src.countryCode,
          status: 'complete',
        })),
        ...(purity?.sources || []).map(src => ({
          name: `${src.name}（纯净度）`, item: '第三方风险分',
          value: `${src.score} / 100`,
          status: 'complete',
        })),
      ]
    : queriedGeo.length
      ? queriedGeo.map(record => ({
          name: record.source || 'IP 归属库', item: '归属地 / ASN', url: record.sourceUrl,
          value: record.status === 'complete' ? `${web.location}${record.asn ? ` / ${record.asn}` : ''}` : (record.error || '查询失败'),
          status: record.status,
        }))
      : (intelligence.errors || []).map(err => ({
          name: 'IP 归属服务', item: '查询状态',
          value: err.message || '查询失败',
          status: 'failed',
        }));
  const errors = [
    ...(native.errors || []), ...(intelligence.errors || []),
    ...sources.filter(source => source.status !== 'complete').map(source => ({ scope: source.id, message: source.error || '未取得出口样本' })),
  ];
  const details = [
    ['网络类型', geo?.networkType ? `${geo.networkType}${geo.networkTypeSource ? `（${geo.networkTypeSource}）` : ''}` : (geo ? '来源未提供' : geoUnavailable), geo?.networkType ? '' : 'muted'],
    ['IP 纯净度', purityDetailText, purity && Number.isInteger(purity.score) ? '' : 'muted'],
    ['ASN', geo?.asn ? String(geo.asn) : geo ? '来源未提供' : geoUnavailable, geo?.asn ? 'mono' : 'muted'],
    ['运营商 / 组织', geo?.organization || geo?.org || (geo ? '来源未提供' : geoUnavailable), geo?.organization || geo?.org ? '' : 'muted'],
    ['IP 归属时区', geo?.timeZone || (geo ? '来源未提供' : geoUnavailable), geo?.timeZone ? 'mono' : 'muted'],
    ['多库归属对照', consensusText, consensus?.sourceCount > 1 ? '' : 'muted'],
    ['Proxy 标签', privacy ? (privacy.proxy ? '已识别' : '未识别') : '未接入数据源', privacy ? '' : 'muted'],
    ['VPN 标签', privacy ? (privacy.vpn ? '已识别' : '未识别') : '未接入数据源', privacy ? '' : 'muted'],
    ['Tor 出口', privacy ? (privacy.tor ? '已识别' : '未识别') : '未接入数据源', privacy ? '' : 'muted'],
    ...unknownRows(['黑名单', '近 90 天滥用举报', '最近举报时间'], '未接入数据源'),
  ];
  const ipv6Diagnostics = native.diagnostics?.ipv6 || null;
  const webRTCDiagnostics = native.diagnostics?.webrtc || null;
  return {
    ...report, id: native.id || report.id, date: new Date().toISOString(), status: 'complete', scanStatus: 'complete',
    startedAt: browser.startedAt || native.date, sessionId: browser.sessionId,
    sources, target: web.target || report.target, addressFamily: 'IPv4',
    browserTimeZone: browser.timeZone || '', timeZone: browser.timeZone || '', macTimeZone: device.timeZone || '',
    utcOffset: browser.utcOffset || '未读取', browserUtcOffset: browser.utcOffset || '未读取', macUtcOffset: device.utcOffset || '未读取',
    language: browser.language || '未读取', languages: browser.languages || [], macLanguage: device.language || '未读取',
    region: device.region || localizedCountry(device.regionCode) || '未读取', regionCode: device.regionCode || '',
    macLocale: device.locale || '', location: web.location, ipTimeZone: geo?.timeZone || '',
    networkType: geo?.networkType || '未判定', networkTypeSource: geo?.networkTypeSource || '',
    ipPurity: purity, geoConsensus: consensus, reputation: purity && Number.isInteger(purity.score) ? purityInfo.label : '未查询',
    dns: dnsStatus, dnsStatus, dnsSummary, dnsResolvers,
    ipv6, ipv6Diagnostics, webRTC: rtc, webRTCDiagnostics, webRTCSummary: webRTCSummary(rtc, webRTCDiagnostics),
    networkMetrics: [
      ['IPv6 出口', ipv6Display(ipv6, false, ipv6Diagnostics).label, ipv6.status === 'complete' ? 'mono' : 'muted'],
      ['HTTPS 往返延迟', medianMs === null ? UNKNOWN : `${Math.round(medianMs)} ms · 浏览器中位数`, medianMs === null ? 'muted' : 'mono'],
      ['HTTPS 请求成功数', `${successful.length} / ${samples.length} 次`, 'mono'],
      ['出口短时观测', successful.length ? `${((browser.durationMs || 0) / 1000).toFixed(1)} 秒 · ${successful.length} 次响应 · ${new Set(successful.map(sample => sample.ip)).size} 个 IPv4` : UNKNOWN, successful.length ? '' : 'muted'],
    ],
    connection: observedRows(native.connection, CONNECTION_FIELDS), terminalProxy: observedRows(native.terminalProxy, PROXY_FIELDS),
    proxyChain: native.proxyChain || { status: 'unavailable', nodes: [], error: '本机检测服务没有返回代理节点信息' },
    ipIntelligence: details, intelligenceSources: sourceResults,
    riskSignals,
    errors, browserSamples: samples, nativeReady: Boolean(device.timeZone),
  };
}
