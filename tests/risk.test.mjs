import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateRisk } from '../src/risk.js';

function sample() {
  return {
    date: '2026-11-30T10:00:00Z', target: 'probe.example.test', addressFamily: 'IPv4',
    region: '中国大陆', regionCode: 'CN', timeZone: 'Asia/Singapore', ipTimeZone: 'America/New_York',
    language: 'zh-CN', macLanguage: '简体中文', webRTC: 'pending',
    sources: [
      { id: 'web', name: '浏览器', ip: '203.0.113.8', countryCode: 'US' },
      { id: 'mac', name: 'Mac 客户端', ip: '203.0.113.8', countryCode: 'US' },
      { id: 'terminal', name: '当前终端', ip: '198.51.100.24', countryCode: 'JP' },
    ],
  };
}
function completeCleanSample() {
  const report = sample();
  report.sessionId = 'test-session';
  report.region = '新加坡'; report.regionCode = 'SG'; report.ipTimeZone = report.timeZone;
  report.sources.forEach(source => { source.ip = '1.1.1.1'; source.countryCode = 'US'; source.status = 'complete'; });
  report.ipv6 = { status: 'complete', ip: '2606:4700:4700::1111', countryCode: 'US', addressFamily: 'IPv6', target: report.target, date: report.date, sessionId: report.sessionId };
  report.webRTC = { status: 'complete', target: report.target, date: report.date, sessionId: report.sessionId,
    candidates: [{ type: 'srflx', address: '1.1.1.1', addressFamily: 'IPv4', protocol: 'udp', date: report.date }] };
  report.riskSignals = {
    blacklist: { status: 'complete', listed: false }, abuse: { status: 'complete', count: 0 },
    privacy: { status: 'complete', vpn: false, proxy: false, tor: false },
  };
  return report;
}

test('CN region is red but the 35-point partial assessment remains a review priority', () => {
  const result = evaluateRisk(sample());
  assert.equal(result.score, 35);
  assert.equal(result.level, 'warning');
  assert.equal(result.label, '需核查');
  assert.equal(result.fields['device.macRegion'].level, 'critical');
  assert.match(result.fields['device.macRegion'].reason, /不证明实际所在地/);
  assert.equal(result.completed, 4);
  assert.equal(result.total, 9);
  assert.equal(result.unknowns.length, 5);
  assert.equal(result.complete, false);
  assert.equal(result.fields['source.terminal.ip'].level, 'warning');
});

test('language, proxy configuration, hosting and known privacy tags alone do not add points', () => {
  const report = completeCleanSample();
  report.connection = [['HTTPS 代理', '127.0.0.1:7890']]; report.networkType = '托管网络';
  report.riskSignals.privacy = { status: 'complete', vpn: true, proxy: true, tor: true };
  const result = evaluateRisk(report);
  assert.equal(result.score, 0); assert.equal(result.complete, true);
  assert.equal(result.findings.length, 0);
  report.language = 'en-US'; report.macLanguage = 'English';
  assert.equal(evaluateRisk(report).score, result.score);
});

test('unknown and partial data never become a green safety result', () => {
  const empty = evaluateRisk({});
  assert.equal(empty.score, null); assert.equal(empty.level, 'neutral'); assert.equal(empty.completed, 0);
  const partial = completeCleanSample(); delete partial.riskSignals; partial.webRTC = 'pending';
  const result = evaluateRisk(partial);
  assert.equal(result.score, 0); assert.equal(result.label, '待补全');
  assert.equal(result.level, 'neutral'); assert.equal(result.complete, false);
});

test('unsupported egress dominates the geographic group without double counting Mac region', () => {
  const report = sample();
  report.sources[2].countryCode = 'CN';
  const result = evaluateRisk(report);
  assert.equal(result.score, 95); assert.equal(result.level, 'critical');
  assert.equal(result.findings.find(item => item.id === 'mac-region-signal').points, 0);
  assert.equal(result.fields['source.terminal.ip'].level, 'critical');
  assert.equal(result.fields['source.terminal.location'].level, 'critical');
});

test('Chinese display names resolve to CN without using a language code', () => {
  for (const region of ['中国', '中国大陆', '中国（大陆）']) {
    const report = completeCleanSample(); report.region = region; delete report.regionCode;
    assert.equal(evaluateRisk(report).fields['device.macRegion'].level, 'critical');
  }
  const conflicting = completeCleanSample(); conflicting.region = '中国'; conflicting.regionCode = 'SG';
  assert.equal(evaluateRisk(conflicting).fields['device.macRegion'], undefined);
  assert.match(evaluateRisk(conflicting).unknowns.find(item => item.id === 'mac-region').label, /待核对/);
});

test('unverified countries are unknown rather than guessed supported or unsupported', () => {
  const report = completeCleanSample();
  report.sources[0].countryCode = 'ZZ'; report.region = '未知地区'; report.regionCode = 'ZZ';
  const result = evaluateRisk(report);
  assert.equal(result.score, 0); assert.equal(result.complete, false);
  assert.ok(result.unknowns.some(item => item.id === 'egress-region'));
  assert.ok(result.unknowns.some(item => item.id === 'mac-region'));
});

test('route labels and scenario strings never override observed addresses', () => {
  const report = completeCleanSample(); report.scenario = 'split';
  report.sources[2].route = '出口 B';
  assert.equal(evaluateRisk(report).score, 0);
  report.sources[2].ip = '8.8.8.8'; report.scenario = 'aligned';
  assert.equal(evaluateRisk(report).score, 20);
});

test('different targets, families, time windows, duplicates and missing samples are not comparable', () => {
  const variants = [
    report => { report.sources[2].target = 'other.example.test'; },
    report => { report.sources[2].addressFamily = 'IPv6'; },
    report => { report.sources[2].date = '2026-11-30T10:00:31Z'; },
    report => { report.sources.pop(); },
    report => { report.sources.push({ ...report.sources[0] }); },
    report => { report.sources[2].ip = '999.1.1.1'; },
  ];
  for (const mutate of variants) {
    const report = sample(); mutate(report);
    const result = evaluateRisk(report);
    assert.ok(result.unknowns.some(item => item.id === 'egress-comparison'));
    assert.ok(!result.findings.some(item => item.id === 'egress-mismatch'));
  }
});

test('both devices sharing one time-zone difference add only five points', () => {
  const report = completeCleanSample(); report.ipTimeZone = 'America/New_York';
  const result = evaluateRisk(report);
  assert.equal(result.score, 5);
  assert.equal(result.fields['device.browserTimeZone'].points, 5);
  assert.equal(result.fields['device.macTimeZone'].points, 5);
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].reason, /旅行/);
  report.macTimeZone = 'not-a-timezone';
  assert.equal(evaluateRisk(report).findings.length, 0);
  assert.ok(evaluateRisk(report).unknowns.some(item => item.id === 'time-zone'));
});

test('failed intelligence responses and empty WebRTC candidates remain unknown', () => {
  const report = completeCleanSample();
  report.riskSignals.blacklist = { status: 'failed', listed: false };
  report.riskSignals.abuse = { status: 'failed', count: 0 };
  report.webRTC = { status: 'complete', candidates: [] };
  const result = evaluateRisk(report);
  assert.equal(result.complete, false);
  assert.equal(result.score, 0);
  assert.ok(['blacklist', 'abuse', 'webrtc'].every(id => result.unknowns.some(item => item.id === id)));
});

test('valid generic reputation findings remain orange and cap the total at 100', () => {
  const report = sample(); report.sources[2].countryCode = 'CN';
  report.riskSignals = { blacklist: { status: 'complete', listed: true, source: 'Test list' }, abuse: { status: 'complete', count: 2 } };
  const result = evaluateRisk(report);
  assert.equal(result.rawScore, 110); assert.equal(result.score, 100);
  assert.equal(result.fields['intelligence.blacklist'].level, 'warning');
  assert.match(result.fields['intelligence.abuse'].reason, /不能直接推断/);
});

test('evaluation is deterministic and does not mutate its report', () => {
  const report = sample(); const before = structuredClone(report);
  const first = evaluateRisk(report);
  assert.deepEqual(report, before); assert.deepEqual(evaluateRisk(report), first);
  assert.doesNotThrow(() => evaluateRisk(null));
});

test('explicit failed sources cannot reuse a prior IP, country or path comparison', () => {
  const report = completeCleanSample();
  report.sources[2] = { ...report.sources[2], status: 'failed', ip: '8.8.8.8', countryCode: 'CN' };
  const result = evaluateRisk(report);
  assert.equal(result.score, 0);
  assert.equal(result.fields['source.terminal.ip'], undefined);
  assert.ok(result.unknowns.some(item => item.id === 'egress-region'));
  assert.ok(result.unknowns.some(item => item.id === 'egress-comparison'));
  assert.equal(result.completed, 7);
});

test('new completed IPv4 sources must be public and obey their declared family', () => {
  for (const ip of ['10.1.2.3', '100.64.0.1', '192.168.1.1', '203.0.113.8', '127.0.0.1']) {
    const report = completeCleanSample();
    report.sources[0].ip = ip; report.sources[0].countryCode = 'CN';
    const result = evaluateRisk(report);
    assert.ok(!result.findings.some(item => item.id === 'unsupported-egress'), ip);
    assert.ok(result.unknowns.some(item => item.id === 'egress-comparison'), ip);
  }
  const report = completeCleanSample(); report.sources[0].addressFamily = 'IPv6';
  assert.ok(evaluateRisk(report).unknowns.some(item => item.id === 'egress-region'));
});

test('IPv6 malformed, private, documentation and scope-specific values are not usable exits', () => {
  for (const ip of ['foo:bar', '1:2::3::4', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '::', '::1',
    'fe80::1', 'fc00::1', '2001:db8::1', '3fff::1', '::ffff:127.0.0.1', '::ffff:1.1.1.1',
    'ff02::1', '2606:4700::1111%en0', '[2606:4700::1111]', '2606:4700::1111 ']) {
    const report = completeCleanSample(); report.ipv6.ip = ip; report.ipv6.countryCode = 'CN';
    const result = evaluateRisk(report);
    assert.ok(result.unknowns.some(item => item.id === 'ipv6'), ip);
    assert.equal(result.fields['network.ipv6'], undefined, ip);
  }
});

test('IPv6 policy assessment needs a successful country result bound to the observed IP', () => {
  const report = completeCleanSample(); delete report.ipv6.countryCode;
  let result = evaluateRisk(report);
  assert.ok(result.unknowns.some(item => item.id === 'ipv6' && /归属/.test(item.label)));
  report.ipv6.geo = { status: 'failed', countryCode: 'CN', ip: report.ipv6.ip };
  assert.equal(evaluateRisk(report).fields['network.ipv6'], undefined);
  report.ipv6.geo = { status: 'complete', countryCode: 'CN', ip: '2606:4700:4700::1001' };
  assert.ok(evaluateRisk(report).unknowns.some(item => item.id === 'ipv6'));
  report.ipv6.geo.ip = '2606:4700:4700:0:0:0:0:1111';
  result = evaluateRisk(report);
  assert.equal(result.score, 70); assert.equal(result.fields['network.ipv6'].level, 'critical');
  assert.equal(result.complete, true);
});

test('IPv6 and IPv4 unsupported regions and Mac region share one geographic score', () => {
  const report = completeCleanSample(); report.sources[0].countryCode = 'CN'; report.ipv6.countryCode = 'CN';
  report.region = '中国大陆'; report.regionCode = 'CN';
  const result = evaluateRisk(report);
  assert.equal(result.score, 70);
  assert.equal(result.fields['network.ipv6'].points, 0);
  assert.equal(result.fields['device.macRegion'].points, 0);
});

test('RTC accepts only completed public candidates; host, malformed, private and failed results stay unknown', () => {
  for (const address of ['abc.local', 'foo:bar', '10.1.2.3', '100.64.0.1', '192.0.2.1', '203.0.113.8',
    '127.0.0.1', '224.0.0.1', '240.1.1.1', 'fe80::1', 'fd00::1', '2001:db8::1']) {
    const report = completeCleanSample(); report.webRTC.candidates[0].address = address;
    const result = evaluateRisk(report);
    assert.ok(result.unknowns.some(item => item.id === 'webrtc'), address);
    assert.equal(result.fields['network.webrtc'], undefined, address);
  }
  for (const mutate of [
    report => { report.webRTC.status = 'incomplete'; },
    report => { report.webRTC.candidates[0].status = 'failed'; },
    report => { report.webRTC.candidates[0].type = 'host'; },
    report => { report.webRTC.candidates[0].addressFamily = 'IPv6'; },
  ]) {
    const report = completeCleanSample(); mutate(report);
    assert.ok(evaluateRisk(report).unknowns.some(item => item.id === 'webrtc'));
  }
});

test('a valid relay address does not become a client exit or a scored path difference', () => {
  const report = completeCleanSample(); report.webRTC.candidates = [{ type: 'relay', address: '8.8.8.8', addressFamily: 'IPv4' }];
  const result = evaluateRisk(report);
  assert.equal(result.score, 0); assert.equal(result.complete, false);
  assert.equal(result.fields['network.webrtc'], undefined);
  assert.match(result.unknowns.find(item => item.id === 'webrtc').label, /中继/);
});

test('RTC cross-target, cross-session, old or missing metadata observations cannot be scored as leaks', () => {
  const variants = [
    report => { report.webRTC.target = 'stun:stun.cloudflare.com:3478'; },
    report => { report.webRTC.sessionId = 'other-session'; },
    report => { report.webRTC.candidates[0].date = '2026-11-30T10:00:31Z'; },
    report => { delete report.webRTC.target; },
    report => { delete report.webRTC.sessionId; },
    report => { report.sources[0].status = 'failed'; },
  ];
  for (const mutate of variants) {
    const report = completeCleanSample(); report.webRTC.candidates[0].address = '8.8.8.8'; mutate(report);
    const result = evaluateRisk(report);
    assert.equal(result.fields['network.webrtc'], undefined);
    assert.ok(result.unknowns.some(item => item.id === 'webrtc'));
  }
});

test('comparable srflx path differences score once with the three-entry difference group', () => {
  const report = completeCleanSample(); report.webRTC.candidates[0].address = '8.8.8.8';
  let result = evaluateRisk(report);
  assert.equal(result.score, 20); assert.equal(result.fields['network.webrtc'].points, 20);
  assert.match(result.fields['network.webrtc'].reason, /不代表必然泄漏或封号/);
  report.sources[2].ip = '9.9.9.9';
  result = evaluateRisk(report);
  assert.equal(result.score, 20); assert.equal(result.fields['network.webrtc'].points, 0);
  assert.equal(result.findings.find(item => item.id === 'egress-mismatch').points, 20);
});

test('IPv6 srflx uses an IPv6 baseline and canonicalizes equivalent textual representations', () => {
  const report = completeCleanSample();
  report.webRTC.candidates = [{ type: 'srflx', address: '2606:4700:4700:0:0:0:0:1111', addressFamily: 'IPv6', date: report.date }];
  assert.equal(evaluateRisk(report).score, 0);
  assert.equal(evaluateRisk(report).complete, true);
  report.webRTC.candidates[0].address = '2606:4700:4700::1001';
  assert.equal(evaluateRisk(report).score, 20);
  report.ipv6.status = 'failed';
  assert.equal(evaluateRisk(report).fields['network.webrtc'], undefined);
});

test('the actual ipify and Cloudflare metadata contract keeps observed RTC cross-target data unscored', () => {
  const report = completeCleanSample();
  report.sources.forEach(source => { source.target = 'https://api.ipify.org?format=json'; source.date = report.date; source.addressFamily = 'IPv4'; source.sessionId = report.sessionId; });
  report.ipv6.target = 'https://api6.ipify.org?format=json'; delete report.ipv6.countryCode;
  report.webRTC.target = 'stun:stun.cloudflare.com:3478'; report.webRTC.startedAt = report.date;
  report.webRTC.candidates[0].address = '8.8.8.8';
  const result = evaluateRisk(report);
  assert.equal(result.score, 0); assert.equal(result.level, 'neutral');
  assert.deepEqual(result.unknowns.map(item => item.id).sort(), ['ipv6', 'webrtc']);
  assert.equal(result.completed, 7); assert.equal(result.total, 9);
});

test('verified unsupported srflx geography is a regional clue even when its target cannot be compared', () => {
  const report = completeCleanSample();
  report.webRTC.target = 'stun:stun.cloudflare.com:3478';
  report.webRTC.candidates[0].geo = { status: 'complete', ip: '1.1.1.1', countryCode: 'CN' };
  report.region = '中国大陆'; report.regionCode = 'CN';
  const result = evaluateRisk(report);
  assert.equal(result.score, 70);
  assert.equal(result.fields['network.webrtc'].id, 'unsupported-webrtc-region');
  assert.equal(result.fields['network.webrtc'].level, 'critical');
  assert.equal(result.fields['device.macRegion'].points, 0);
  assert.ok(result.unknowns.some(item => item.id === 'webrtc'));
  assert.ok(!result.findings.some(item => item.id === 'webrtc-path-mismatch'));
  assert.match(result.fields['network.webrtc'].reason, /不等同于泄漏/);
});

test('IPv4, IPv6 and reflected-country warnings never compound within the region group', () => {
  const report = completeCleanSample();
  report.sources[0].countryCode = 'CN'; report.ipv6.countryCode = 'CN'; report.webRTC.candidates[0].countryCode = 'CN';
  const result = evaluateRisk(report);
  assert.equal(result.score, 70);
  assert.equal(result.fields['network.ipv6'].points, 0);
  assert.equal(result.fields['network.webrtc'].points, 0);
});

test('relay geography, failed geo, mismatched geo and incomplete RTC never create unsupported-client findings', () => {
  for (const mutate of [
    report => { report.webRTC.candidates[0].type = 'relay'; },
    report => { report.webRTC.status = 'incomplete'; },
    report => { report.webRTC.candidates[0].geo.status = 'failed'; },
    report => { report.webRTC.candidates[0].geo.ip = '8.8.8.8'; },
  ]) {
    const report = completeCleanSample();
    report.webRTC.candidates[0].countryCode = 'CN';
    report.webRTC.candidates[0].geo = { status: 'complete', ip: '1.1.1.1', countryCode: 'CN' };
    mutate(report);
    const result = evaluateRisk(report);
    assert.equal(result.score, 0);
    assert.ok(!result.findings.some(item => item.id === 'unsupported-webrtc-region'));
  }
});

test('a reflected policy-region warning retains red priority over a separately comparable path difference', () => {
  const report = completeCleanSample();
  report.webRTC.candidates[0].address = '8.8.8.8'; report.webRTC.candidates[0].countryCode = 'CN';
  const result = evaluateRisk(report);
  assert.equal(result.score, 90);
  assert.equal(result.fields['network.webrtc'].level, 'critical');
  assert.equal(result.findings.find(item => item.id === 'webrtc-path-mismatch').points, 20);
});

test('real completed observations without a shared session are not a complete comparison', () => {
  const report = completeCleanSample(); delete report.sessionId;
  const result = evaluateRisk(report);
  assert.ok(result.unknowns.some(item => item.id === 'egress-comparison'));
  assert.ok(result.unknowns.some(item => item.id === 'webrtc'));
});

test('a failed browser source cannot supply stale IP time-zone evidence', () => {
  const report = completeCleanSample(); report.sources[0].status = 'failed'; report.ipTimeZone = 'America/New_York';
  const result = evaluateRisk(report);
  assert.equal(result.fields['device.browserTimeZone'], undefined);
  assert.equal(result.fields['device.macTimeZone'], undefined);
  assert.ok(result.unknowns.some(item => item.id === 'time-zone'));
  assert.equal(result.score, 0);
});
