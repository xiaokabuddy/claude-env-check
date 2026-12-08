import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateRisk } from '../src/risk.js';
import { getFieldVisual, getEgressVisual } from '../src/status.js';

function reportSample() {
  const metadata = { status: 'complete', target: 'https://probe.example.test', date: '2026-12-01T10:00:00Z', sessionId: 'visual-test' };
  return {
    ...metadata, region: '新加坡', regionCode: 'SG',
    browserTimeZone: 'America/New_York', macTimeZone: 'America/New_York', ipTimeZone: 'America/New_York',
    sources: ['web', 'mac', 'terminal'].map(id => ({ ...metadata, id, ip: '1.1.1.1', addressFamily: 'IPv4', countryCode: 'US', geoSource: 'test-source' })),
    ipv6: { ...metadata, ip: '2606:4700:4700::1111', addressFamily: 'IPv6', countryCode: 'US', geoSource: 'test-source' },
    webRTC: { ...metadata, candidates: [{ ...metadata, type: 'srflx', address: '1.1.1.1', addressFamily: 'IPv4' }] },
    riskSignals: {
      blacklist: { status: 'complete', listed: false }, abuse: { status: 'complete', count: 0 },
      privacy: { status: 'complete', vpn: false, proxy: false, tor: false },
    },
  };
}
const visual = (report, field) => getFieldVisual(report, evaluateRisk(report), field);
const egress = report => getEgressVisual(report, evaluateRisk(report));

test('an unobserved field and a missing assessment never look successful', () => {
  const fields = ['device.macRegion', 'device.browserTimeZone', 'source.web.ip', 'source.web.location', 'network.ipv6', 'network.webrtc', 'intelligence.blacklist', 'intelligence.abuse', 'intelligence.privacy'];
  for (const field of fields) assert.equal(visual({}, field).tone, 'neutral', field);
  assert.equal(getFieldVisual(reportSample(), {}, 'device.macRegion').tone, 'neutral');
  assert.equal(getFieldVisual(reportSample(), undefined, 'device.macTimeZone').tone, 'neutral');
  assert.deepEqual(getEgressVisual(), { tone: 'neutral', label: '待对照' });
});

test('individual IP success means a valid successful sample, not a completed comparison', () => {
  const report = reportSample(); report.sources[2].status = 'failed';
  assert.deepEqual(visual(report, 'source.web.ip'), { tone: 'success', label: '已取得地址' });
  assert.equal(visual(report, 'source.terminal.ip').tone, 'neutral');
  assert.equal(egress(report).tone, 'neutral');
  for (const ip of ['999.1.1.1', '127.0.0.1', '192.168.1.1', '203.0.113.8']) {
    report.sources[0].ip = ip;
    assert.equal(visual(report, 'source.web.ip').tone, 'neutral', ip);
  }
  report.sources[0].ip = '1.1.1.1'; delete report.sources[0].status;
  assert.equal(visual(report, 'source.web.ip').tone, 'neutral');
});

test('supported source locations require successful bound geo and an assessed region rule', () => {
  const report = reportSample();
  assert.equal(visual(report, 'source.web.location').tone, 'success');
  report.sources[2].countryCode = 'ZZ';
  assert.equal(visual(report, 'source.web.location').tone, 'info');
  assert.equal(visual(report, 'source.terminal.location').tone, 'info');
  report.sources[2].countryCode = 'US'; delete report.sources[0].geoSource;
  assert.equal(visual(report, 'source.web.location').tone, 'neutral');
  report.sources[0].geo = { status: 'complete', ip: '8.8.8.8', countryCode: 'US' };
  assert.equal(visual(report, 'source.web.location').tone, 'neutral');
  report.sources[0].geo.ip = '1.1.1.1';
  assert.equal(visual(report, 'source.web.location').tone, 'success');
});

test('risk field findings have priority over successfully collected values', () => {
  const report = reportSample(); report.sources[2].ip = '8.8.8.8';
  assert.equal(visual(report, 'source.terminal.ip').tone, 'warning');
  assert.equal(visual(report, 'source.terminal.location').tone, 'warning');
  report.sources[2].countryCode = 'CN';
  assert.equal(visual(report, 'source.terminal.ip').tone, 'critical');
  assert.equal(visual(report, 'source.terminal.location').tone, 'critical');
  assert.equal(visual(report, 'source.web.location').tone, 'success');
});

test('Mac regions distinguish assessed settings, flagged settings and unknown/conflicting settings', () => {
  const report = reportSample();
  assert.equal(visual(report, 'device.macRegion').tone, 'success');
  report.regionCode = 'CN'; report.region = '中国大陆';
  assert.equal(visual(report, 'device.macRegion').tone, 'critical');
  report.regionCode = 'SG';
  assert.equal(visual(report, 'device.macRegion').tone, 'neutral');
  report.regionCode = 'ZZ'; report.region = '未知地区';
  assert.equal(visual(report, 'device.macRegion').tone, 'neutral');
});

test('timezone success requires an evaluated comparison, with warnings on the differing device only', () => {
  const report = reportSample();
  assert.equal(visual(report, 'device.browserTimeZone').tone, 'success');
  assert.equal(visual(report, 'device.macTimeZone').tone, 'success');
  report.macTimeZone = 'Asia/Singapore';
  assert.equal(visual(report, 'device.macTimeZone').tone, 'warning');
  assert.equal(visual(report, 'device.browserTimeZone').tone, 'success');
  delete report.ipTimeZone;
  assert.equal(visual(report, 'device.browserTimeZone').tone, 'neutral');
  assert.equal(visual(report, 'device.macTimeZone').tone, 'neutral');
});

test('valid IPv6 is informational, failed or invalid observations are unknown and regional flags remain red', () => {
  const report = reportSample();
  assert.equal(visual(report, 'network.ipv6').tone, 'info');
  delete report.ipv6.countryCode;
  assert.equal(visual(report, 'network.ipv6').tone, 'info');
  report.ipv6.countryCode = 'CN';
  assert.equal(visual(report, 'network.ipv6').tone, 'critical');
  report.ipv6.status = 'failed';
  assert.equal(visual(report, 'network.ipv6').tone, 'neutral');
  report.ipv6.status = 'complete'; report.ipv6.ip = 'foo:bar';
  assert.equal(visual(report, 'network.ipv6').tone, 'neutral');
});

test('WebRTC success requires a completed comparable rule, not merely a candidate', () => {
  const report = reportSample();
  assert.equal(visual(report, 'network.webrtc').tone, 'success');
  report.webRTC.candidates[0].target = 'stun:stun.example.test:3478';
  assert.equal(visual(report, 'network.webrtc').tone, 'info');
  report.webRTC.candidates[0].type = 'relay';
  assert.equal(visual(report, 'network.webrtc').tone, 'info');
  report.webRTC.candidates[0].address = '192.168.1.1';
  assert.equal(visual(report, 'network.webrtc').tone, 'neutral');
  report.webRTC.candidates[0].address = '1.1.1.1'; report.webRTC.status = 'failed';
  assert.equal(visual(report, 'network.webrtc').tone, 'neutral');
});

test('only explicit completed negative intelligence queries get green', () => {
  const report = reportSample();
  for (const field of ['blacklist', 'abuse', 'privacy', 'proxy', 'vpn', 'tor']) assert.equal(visual(report, `intelligence.${field}`).tone, 'success', field);
  report.riskSignals.blacklist.listed = true; report.riskSignals.abuse.count = 2; report.riskSignals.privacy.vpn = true;
  assert.equal(visual(report, 'intelligence.blacklist').tone, 'warning');
  assert.equal(visual(report, 'intelligence.abuse').tone, 'warning');
  assert.equal(visual(report, 'intelligence.privacy').tone, 'info');
  assert.equal(visual(report, 'intelligence.vpn').tone, 'info');
  assert.equal(visual(report, 'intelligence.proxy').tone, 'success');
  report.riskSignals.blacklist = { status: 'failed', listed: false };
  report.riskSignals.abuse = { status: 'pending', count: 0 };
  report.riskSignals.privacy = { status: 'failed', vpn: false, proxy: false, tor: false };
  for (const field of ['blacklist', 'abuse', 'privacy', 'proxy', 'vpn', 'tor']) assert.equal(visual(report, `intelligence.${field}`).tone, 'neutral', field);
});

test('egress consistency is independent of unrelated timezone and geographic warnings', () => {
  const report = reportSample(); report.macTimeZone = 'Asia/Singapore';
  assert.deepEqual(egress(report), { tone: 'success', label: '出口一致' });
  report.sources.forEach(source => { source.countryCode = 'CN'; });
  assert.equal(egress(report).tone, 'success');
  report.sources[2].ip = '8.8.8.8';
  assert.deepEqual(egress(report), { tone: 'warning', label: '出口不一致' });
});

test('incomplete or incomparable egress samples remain pending even with equal IP strings', () => {
  for (const change of [
    report => { report.sources[2].status = 'failed'; },
    report => { report.sources[2].target = 'https://other.example.test'; },
    report => { report.sources[2].sessionId = 'previous-run'; },
    report => { report.sources[2].date = '2026-12-01T10:01:00Z'; },
    report => { report.sources.pop(); },
    report => { report.sources.push({ ...report.sources[0] }); },
  ]) {
    const report = reportSample(); change(report);
    assert.deepEqual(egress(report), { tone: 'neutral', label: '待对照' });
  }
});

test('visual classification does not mutate observations or the score', () => {
  const report = reportSample(); report.macTimeZone = 'Asia/Singapore';
  const risk = evaluateRisk(report); const before = structuredClone({ report, risk });
  for (const field of ['device.macRegion', 'source.web.ip', 'network.ipv6', 'network.webrtc', 'intelligence.proxy']) getFieldVisual(report, risk, field);
  getEgressVisual(report, risk);
  assert.deepEqual({ report, risk }, before);
  assert.equal(risk.score, 5);
});
