import test from 'node:test';
import assert from 'node:assert/strict';
import { createReport, buildReport, formatCompactDate } from '../src/report.js';
import { ipv6Display, networkTypeDisplay, purityDisplay, rtcDisplay } from '../src/presentation.js';
import { collectBrowser, collectWebRTC, retryWebRTCProbe, runDetection, isPublicIPv4, isPublicIPv6, IPV4_TARGET, IPV6_TARGET } from '../src/probes.js';
import { evaluateRisk } from '../src/risk.js';
import { getFieldVisual } from '../src/status.js';

const json = value => ({ ok: true, json: async () => value });
const originalFetch = globalThis.fetch;
const originalRTC = globalThis.RTCPeerConnection;
const originalSetTimeout = globalThis.setTimeout;
test.afterEach(() => { globalThis.fetch = originalFetch; globalThis.RTCPeerConnection = originalRTC; globalThis.setTimeout = originalSetTimeout; });

function sampleSource(id, ip = '8.8.8.8', extra = {}) {
  return { id, ip, status: 'complete', date: new Date().toISOString(), target: IPV4_TARGET, addressFamily: 'IPv4', ...extra };
}

test('initial report contains no sample locations, addresses or pass states', () => {
  const report = createReport();
  assert.equal(report.status, 'idle');
  assert.equal(report.date, null);
  assert.ok(report.sources.every(source => source.status === 'pending' && !source.ip));
  assert.equal(report.regionCode, '');
  assert.equal(report.intelligenceSources.length, 0);
  assert.equal(report.dnsResolvers.length, 0);
  assert.equal(formatCompactDate(null), '—');
});

test('failed sources and intelligence never preserve an old successful address or country', () => {
  const report = buildReport({
    browser: { source: sampleSource('web', '8.8.8.8', { status: 'failed', countryCode: 'US' }) },
    native: { sources: [sampleSource('mac')] },
    intelligence: { records: [{ ip: '8.8.8.8', status: 'failed', countryCode: 'CN', source: 'failed-source' }] },
  });
  assert.equal(report.sources[0].ip, '');
  assert.equal(report.sources[0].countryCode, '');
  assert.equal(report.sources[1].countryCode, '');
  assert.equal(report.ipTimeZone, '');
  assert.equal(report.reputation, '未查询');
  assert.deepEqual(report.riskSignals, {});
});

test('report preserves different Mac/browser values and measures actual samples without fake DNS receipts', () => {
  const report = buildReport({
    browser: {
      source: sampleSource('web'), timeZone: 'Europe/London', utcOffset: 'UTC+00:00', language: 'en-GB',
      samples: [{ status: 'complete', ip: '8.8.8.8', durationMs: 200 }, { status: 'failed' }, { status: 'complete', ip: '8.8.4.4', durationMs: 400 }], durationMs: 1800,
    },
    native: {
      device: { timeZone: 'Asia/Singapore', utcOffset: 'UTC+08:00', regionCode: 'CN', language: 'zh-Hans-CN' },
      dnsResolvers: [{ ip: '192.168.1.1', name: '系统配置' }], dnsStatus: 'configured',
      sources: [sampleSource('mac'), sampleSource('terminal', '8.8.4.4')],
    },
    intelligence: { records: [{ ip: '8.8.8.8', status: 'complete', countryCode: 'US', city: 'New York', timeZone: 'America/New_York', asn: 'AS15169', organization: 'Google', source: 'test-geo' }] },
  });
  assert.equal(report.region, '中国大陆');
  assert.equal(report.browserTimeZone, 'Europe/London');
  assert.equal(report.macTimeZone, 'Asia/Singapore');
  assert.equal(report.macUtcOffset, 'UTC+08:00');
  assert.equal(report.utcOffset, 'UTC+00:00');
  assert.equal(report.dnsSummary, '系统配置 · 1 个地址');
  assert.match(report.networkMetrics.find(([label]) => label === '出口短时观测')[1], /1\.8 秒 · 2 次响应 · 2 个 IPv4/);
  assert.match(report.networkMetrics.find(([label]) => label === 'HTTPS 往返延迟')[1], /^300 ms/);
  assert.equal(report.sources[2].name, '检测进程（curl）');
  assert.equal(report.sources[0].countryCode, 'US');
  assert.equal(report.sources[2].countryCode, '');
  assert.equal(report.intelligenceSources[0].status, 'complete');
});

test('a failed geolocation query differs from an unqueried source and never provides candidate geography', () => {
  const browser = { source: sampleSource('web'), webRTC: { status: 'complete', candidates: [{ type: 'srflx', address: '8.8.8.8' }] } };
  const missing = buildReport({ browser });
  const failed = buildReport({ browser, intelligence: { records: [{ ip: '8.8.8.8', status: 'failed', source: 'test' }] } });
  assert.equal(missing.ipIntelligence.find(([label]) => label === 'ASN')[1], '未查询');
  assert.equal(failed.ipIntelligence.find(([label]) => label === 'ASN')[1], '查询失败');
  assert.equal(failed.ipIntelligence.find(([label]) => label === '多库归属对照')[1], '查询失败');
  assert.equal(failed.sources[0].location, '归属查询失败');
  assert.equal(failed.webRTC.candidates[0].geo.status, 'unknown');
  assert.equal(failed.webRTC.candidates[0].countryCode, '');
});

test('only public IPs qualify for probes and intelligence queries', () => {
  for (const value of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '172.16.0.1', '100.64.0.1', '169.254.1.1', '203.0.113.1', '224.0.0.1', '999.1.1.1', '008.8.8.8']) assert.equal(isPublicIPv4(value), false, value);
  assert.equal(isPublicIPv4('8.8.8.8'), true);
  for (const value of ['::1', 'fe80::1', 'fd00::1', '2001:db8::1', '2001:1ff::1', '2001:20::1', '3fff:fff::1', '::ffff:127.0.0.1', '2001:zz::1']) assert.equal(isPublicIPv6(value), false, value);
  assert.equal(isPublicIPv6('2606:4700:4700::1111'), true);
});

test('browser runs its own three uncached HTTPS samples and does not invent IPv6 success', async () => {
  const requests = [];
  globalThis.RTCPeerConnection = undefined;
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    if (url.startsWith(IPV6_TARGET)) throw new TypeError('network failed');
    return json({ ip: '8.8.8.8' });
  };
  const browser = await collectBrowser({ sessionId: 'test-session' });
  assert.equal(browser.samples.length, 3);
  assert.ok(browser.samples.every(sample => sample.status === 'complete' && sample.target === IPV4_TARGET));
  assert.equal(browser.source.ip, '8.8.8.8');
  assert.equal(browser.ipv6.status, 'failed');
  assert.equal(browser.ipv6.reason, 'network_or_browser_error');
  assert.equal(browser.ipv6.ip, undefined);
  assert.equal(browser.webRTC.status, 'unsupported');
  assert.equal(browser.webRTC.termination, 'unsupported');
  assert.equal(browser.webRTC.publicCandidateCount, 0);
  assert.equal(browser.sessionId, 'test-session');
  assert.ok(requests.every(request => request.options.cache === 'no-store' && request.options.credentials === 'omit'));
  assert.equal(new Set(requests.map(request => request.url)).size, requests.length);
});

test('WebRTC does not retain host/private candidates and closes its connection', async () => {
  let closed = false;
  globalThis.RTCPeerConnection = class {
    createDataChannel() {}
    async createOffer() { return {}; }
    async setLocalDescription() {
      this.onicecandidate({ candidate: { type: 'host', address: '192.168.1.2' } });
      this.onicecandidate({ candidate: { type: 'srflx', address: '8.8.8.8', protocol: 'udp' } });
      this.onicecandidate({ candidate: null });
    }
    close() { closed = true; }
  };
  const rtc = await collectWebRTC({ sessionId: 'rtc-test' });
  assert.equal(rtc.status, 'complete');
  assert.equal(rtc.termination, 'ice_complete');
  assert.equal(rtc.hostCandidateCount, 1);
  assert.equal(rtc.publicCandidateCount, 1);
  assert.equal(rtc.candidates.length, 1);
  assert.equal(rtc.candidates[0].address, '8.8.8.8');
  assert.equal(rtc.candidates[0].sessionId, 'rtc-test');
  assert.equal(closed, true);
  assert.ok(Number.isFinite(rtc.durationMs) && rtc.durationMs >= 0);
});

test('empty WebRTC gathering remains unknown and abort closes the connection', async () => {
  let closed = false;
  globalThis.RTCPeerConnection = class {
    createDataChannel() {}
    async createOffer() { return {}; }
    async setLocalDescription() {}
    close() { closed = true; }
  };
  const empty = await collectWebRTC({ timeoutMs: 5 });
  assert.equal(empty.status, 'incomplete');
  assert.equal(empty.termination, 'timeout');
  assert.equal(empty.publicCandidateCount, 0);
  const controller = new AbortController();
  const pending = collectWebRTC({ signal: controller.signal });
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(closed, true);
});

test('IPv6 HTTP failures and invalid responses retain distinct reasons without addresses', async () => {
  globalThis.RTCPeerConnection = undefined;
  const cases = [
    { response: () => ({ ok: false, status: 503 }), reason: 'http_error', httpStatus: 503 },
    { response: () => ({ ok: true, json: async () => { throw new SyntaxError('private response body'); } }), reason: 'invalid_response' },
    { response: () => json({ ip: '8.8.8.8' }), reason: 'invalid_response' },
    { response: () => json(null), reason: 'invalid_response' },
  ];
  for (const scenario of cases) {
    globalThis.fetch = async url => url.startsWith(IPV6_TARGET) ? scenario.response() : json({ ip: '8.8.8.8' });
    const { ipv6 } = await collectBrowser();
    assert.equal(ipv6.status, 'failed');
    assert.equal(ipv6.reason, scenario.reason);
    assert.equal(ipv6.httpStatus, scenario.httpStatus);
    assert.equal(ipv6.ip, undefined);
    assert.equal(ipv6.target, IPV6_TARGET);
    assert.ok(Number.isFinite(ipv6.durationMs));
    assert.ok(!JSON.stringify(ipv6).includes('private response body'));
  }
});

test('IPv6 deadline expiry is a timeout, not proof that IPv6 is unavailable', async () => {
  globalThis.RTCPeerConnection = undefined;
  globalThis.setTimeout = (callback, duration, ...args) => originalSetTimeout(callback, duration === 7500 ? 5 : duration, ...args);
  globalThis.fetch = async (url, options) => url.startsWith(IPV6_TARGET)
    ? new Promise((_resolve, reject) => options.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true }))
    : json({ ip: '8.8.8.8' });
  const { ipv6 } = await collectBrowser();
  assert.equal(ipv6.status, 'failed');
  assert.equal(ipv6.reason, 'timeout');
  assert.equal(ipv6.httpStatus, undefined);
  assert.equal(ipv6.ip, undefined);
  assert.ok(ipv6.durationMs > 0);
});

test('ICE completion without a public candidate differs from a timeout and keeps only safe error codes', async () => {
  globalThis.RTCPeerConnection = class {
    iceGatheringState = 'gathering';
    createDataChannel() {}
    async createOffer() { return {}; }
    async setLocalDescription() {
      this.onicecandidate({ candidate: { type: 'host', address: '192.168.1.2' } });
      this.onicecandidateerror({ errorCode: 701, address: '192.168.1.2', port: 1234, errorText: 'sensitive diagnostic text' });
      this.onicecandidateerror({ errorCode: 701 });
      this.iceGatheringState = 'complete';
      this.onicegatheringstatechange();
    }
    close() { this.iceGatheringState = 'closed'; }
  };
  const rtc = await collectWebRTC();
  assert.equal(rtc.status, 'incomplete');
  assert.equal(rtc.termination, 'ice_complete');
  assert.equal(rtc.gatheringState, 'complete');
  assert.equal(rtc.hostCandidateCount, 1);
  assert.equal(rtc.publicCandidateCount, 0);
  assert.deepEqual(rtc.iceErrorCodes, [701]);
  assert.ok(!JSON.stringify(rtc).includes('192.168.1.2'));
  assert.ok(!JSON.stringify(rtc).includes('sensitive diagnostic text'));
});

test('an observed public candidate remains evidence when further ICE gathering times out', async () => {
  globalThis.RTCPeerConnection = class {
    iceGatheringState = 'gathering';
    createDataChannel() {}
    async createOffer() { return {}; }
    async setLocalDescription() { this.onicecandidate({ candidate: { type: 'srflx', address: '8.8.8.8', protocol: 'udp' } }); }
    close() {}
  };
  const rtc = await collectWebRTC({ timeoutMs: 5 });
  assert.equal(rtc.status, 'complete');
  assert.equal(rtc.termination, 'timeout');
  assert.equal(rtc.gatheringState, 'gathering');
  assert.equal(rtc.publicCandidateCount, 1);
  assert.equal(rtc.candidates[0].address, '8.8.8.8');
});

test('WebRTC API unavailability and setup failures have distinct terminations', async () => {
  globalThis.RTCPeerConnection = undefined;
  const unavailable = await collectWebRTC();
  assert.equal(unavailable.status, 'unsupported');
  assert.equal(unavailable.termination, 'unsupported');
  assert.equal(unavailable.gatheringState, 'unavailable');
  assert.equal(unavailable.publicCandidateCount, 0);
  const failures = [
    class { constructor() { throw new Error('constructor failure'); } },
    class { createDataChannel() {} async createOffer() { throw new Error('offer failure'); } close() {} },
  ];
  for (const implementation of failures) {
    globalThis.RTCPeerConnection = implementation;
    const failed = await collectWebRTC();
    assert.equal(failed.status, 'failed');
    assert.equal(failed.termination, 'setup_failed');
    assert.equal(failed.publicCandidateCount, 0);
    assert.ok(Number.isFinite(failed.durationMs));
  }
});

test('scan uses a same-origin token and sends only observed public addresses to intelligence', async () => {
  const requests = [];
  globalThis.RTCPeerConnection = undefined;
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    if (url === '/api/local/session') return json({ token: 'test-token', ready: true });
    if (url === '/api/local/scan') return json({ device: { timeZone: 'Asia/Singapore', regionCode: 'SG' }, sources: [sampleSource('mac'), sampleSource('terminal', '8.8.4.4')], terminalProxy: [['https_proxy', 'credentials-redacted']] });
    if (url === '/api/local/intelligence') return json({ records: [] });
    if (url.startsWith(IPV6_TARGET)) return json({ ip: '2606:4700:4700::1111' });
    return json({ ip: '8.8.8.8' });
  };
  const report = await runDetection();
  const intelligence = requests.find(request => request.url === '/api/local/intelligence');
  assert.equal(intelligence.options.headers['X-Local-Token'], 'test-token');
  assert.deepEqual(JSON.parse(intelligence.options.body), { ips: ['8.8.8.8', '8.8.4.4', '2606:4700:4700::1111'] });
  assert.ok(!intelligence.options.body.includes('credentials'));
  assert.ok(report.sources.every(source => source.status === 'complete'));
  assert.equal(report.sources[1].sessionId, report.sessionId);
});

test('cancel aborts outstanding network work and does not return a report', async () => {
  globalThis.fetch = async (_url, options) => new Promise((_resolve, reject) => {
    options.signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')), { once: true });
  });
  const controller = new AbortController();
  const pending = runDetection({ signal: controller.signal });
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
});

test('IPv6 and WebRTC presentations surface factual diagnostic reasons without faking passes', () => {
  const failedV6 = { status: 'failed', reason: 'network_or_browser_error' };
  assert.equal(ipv6Display(failedV6, false, { proxyIPv6Enabled: false, hasPublicAddress: false, defaultRoute: null }).label, '代理未开启 IPv6');
  assert.equal(ipv6Display(failedV6, false, { proxyConfigured: true, proxyIPv6Enabled: true, hasPublicAddress: false, defaultRoute: null, nativeProbe: { status: 'failed', reason: 'connection_closed' } }).label, '代理节点不支持 IPv6');
  assert.equal(ipv6Display(failedV6, false, { proxyConfigured: true, proxyIPv6Enabled: true, hasPublicAddress: false, defaultRoute: null, nativeProbe: { status: 'failed', reason: 'tls_failed' } }).label, '代理节点不支持 IPv6');
  assert.equal(ipv6Display(failedV6, false, { proxyConfigured: false, hasPublicAddress: false, defaultRoute: null, nativeProbe: { status: 'failed', reason: 'no_route' } }).label, '本机无公网 IPv6');
  assert.equal(ipv6Display(failedV6, false, null).label, 'IPv6 检测未完成');

  const timeoutRTC = { status: 'incomplete', termination: 'timeout', candidates: [], mdnsHostCount: 2 };
  assert.equal(rtcDisplay(timeoutRTC, false, { proxyUdpEnabled: false, udpDisabledNodes: ['FIXED'] }).label, '代理节点未开启 UDP');
  assert.equal(rtcDisplay(timeoutRTC, false, { proxyUdpEnabled: true, nativeStun: { status: 'complete', hasPublicAddress: true } }).label, '浏览器拦截了 WebRTC 公网 IP');
  assert.equal(rtcDisplay(timeoutRTC, false, { proxyUdpEnabled: true, nativeStun: { status: 'timeout' } }).label, '网络或代理未放行 STUN UDP');
  assert.equal(rtcDisplay(timeoutRTC, false, null).label, '等待公网 IP 超时');

  const completeReport = { status: 'complete', networkTypeSource: 'proxycheck.io' };
  assert.deepEqual(networkTypeDisplay('住宅 / 家宽', completeReport).tone, 'success');
  assert.deepEqual(networkTypeDisplay('机房 / 数据中心', completeReport).tone, 'info');
  assert.equal(purityDisplay({ score: 0, isDatacenter: false, isProxy: false, isVpn: false, isTor: false }, completeReport).tone, 'success');
  assert.equal(purityDisplay({ score: 0, isDatacenter: true, isProxy: false, isVpn: false, isTor: false }, completeReport).tone, 'info');
  assert.equal(purityDisplay({ score: 66, isDatacenter: true, isProxy: true, isVpn: false, isTor: false }, completeReport).tone, 'warning');
  assert.equal(purityDisplay({ score: 88, isDatacenter: true, isProxy: true, isVpn: true, isTor: false }, completeReport).tone, 'critical');
});

test('retryWebRTCProbe enriches public candidates with geolocation so unsupported regions remain critical', async () => {
  globalThis.RTCPeerConnection = class {
    createDataChannel() {}
    async createOffer() { return {}; }
    async setLocalDescription() {
      this.onicecandidate({ candidate: { type: 'srflx', address: '8.8.8.8', protocol: 'udp' } });
      this.onicecandidate({ candidate: null });
    }
    close() {}
  };
  globalThis.fetch = async url => {
    if (url === '/api/local/session') return json({ token: 'retry-token', ready: true });
    if (url === '/api/local/intelligence') {
      return json({
        records: [{ ip: '8.8.8.8', status: 'complete', countryCode: 'CN', country: '中国大陆', city: '北京', source: 'ipquery.io', sourceUrl: 'https://ipquery.io/' }],
      });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };
  const rtc = await retryWebRTCProbe({ sessionId: 'retry-session' });
  assert.equal(rtc.status, 'complete');
  assert.equal(rtc.candidates[0].countryCode, 'CN');
  assert.equal(rtc.candidates[0].geo.status, 'complete');
  const fakeReport = { status: 'complete', webRTC: rtc };
  const risk = evaluateRisk(fakeReport);
  assert.equal(getFieldVisual(fakeReport, risk, 'network.webrtc').tone, 'critical');
});
