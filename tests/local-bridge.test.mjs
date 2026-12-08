import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createLocalBridge } from '../server/local-bridge.mjs';
import { isPublicIP, mergeGeoResults, parseGeoProvider, parseInterfaces, parseProxy, parseResolvers, parseStunBindingResponse, parseWindowsProxy, proxyEnvironment, sanitizeProxy } from '../server/local-collector.mjs';

test('proxy credentials, PAC tokens, and malformed proxy values do not enter reports', () => {
  const sensitive = 'super-secret';
  for (const value of [`http://user:${sensitive}@127.0.0.1:7890`, `https://example.com/private-${sensitive}?token=${sensitive}`, sensitive]) {
    assert.ok(!sanitizeProxy(value, { pac: true }).includes(sensitive));
  }
  const env = proxyEnvironment({ ALL_PROXY: `socks5://user:${sensitive}@127.0.0.1:7891`, NO_PROXY: 'localhost,127.0.0.1', API_KEY: sensitive });
  assert.ok(!JSON.stringify(env).includes(sensitive));
  assert.equal(env.find(row => row[0] === 'ALL_PROXY')[1], 'socks5://127.0.0.1:7891（凭据已隐藏）');
});

test('local and reserved addresses never qualify for external intelligence', () => {
  for (const ip of ['127.0.0.1', '10.0.0.4', '192.168.1.2', '172.31.255.1', '169.254.1.1', '100.64.1.1', '203.0.113.8', '198.51.100.4', '192.0.2.1', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '2001:db8::1', '2001:0db8::1', '3fff::1', 'not-an-ip']) assert.equal(isPublicIP(ip), false, ip);
  for (const ip of ['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111', '2400:3200::1']) assert.equal(isPublicIP(ip), true, ip);
});

test('scutil parsing keeps configured DNS distinct and deduplicates scoped servers', () => {
  assert.deepEqual(parseResolvers('nameserver[0] : 192.168.1.1\n nameserver[1] : fe80::1%en0\n nameserver[0] : 192.168.1.1'), [{ ip: '192.168.1.1', name: '系统配置' }, { ip: 'fe80::1%en0', name: '系统配置' }]);
  const proxy = parseProxy('<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 7890\n HTTPSEnable : 0\n ProxyAutoConfigEnable : 1\n ProxyAutoConfigURLString : https://example.com/secret?token=secret\n ExceptionsList : <array> {\n 0 : localhost\n 1 : 127.0.0.1\n }\n}');
  assert.equal(proxy.find(row => row[0] === 'HTTP 代理')[1], '127.0.0.1:7890');
  assert.equal(proxy.find(row => row[0] === 'HTTPS 代理')[1], '未配置');
  assert.ok(!JSON.stringify(proxy).includes('secret'));
  assert.equal(proxy.find(row => row[0] === '代理绕过')[1], 'localhost, 127.0.0.1');
  const scoped = parseProxy('<dictionary> {\n __SCOPED__ : <dictionary> {\n en0 : <dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 9999\n }\n }\n}');
  assert.equal(scoped.find(row => row[0] === 'HTTP 代理')[1], '未配置');
});

test('interface parser discards MAC addresses', () => {
  const result = parseInterfaces('en0: flags=8863<UP,BROADCAST> mtu 1500\n\tether aa:bb:cc:dd:ee:ff\n\tinet 192.168.1.2 netmask 0xffffff00\n\tstatus: active\nutun0: flags=8051<UP,POINTOPOINT> mtu 1380\n\tinet6 fe80::1%utun0 prefixlen 64\n');
  assert.equal(result[0].name, 'en0');
  assert.equal(result[0].active, true);
  assert.equal(result[1].up, true);
  assert.ok(!JSON.stringify(result).includes('aa:bb'));
});

test('bridge rejects cross-origin, missing token, arbitrary targets, and private IP lookups', async t => {
  let scans = 0, queries = 0;
  const middleware = createLocalBridge({ prepare: async () => ({ ready: true }), collect: async () => { scans++; return { sources: [] }; }, intelligence: async ips => { queries++; return { records: ips }; } });
  const server = createServer((req, res) => middleware(req, res, () => { res.writeHead(404); res.end(); }));
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;
  const request = (path, options = {}) => fetch(`${origin}/api/local/${path}`, options);
  assert.equal((await request('session')).status, 403);
  assert.equal((await request('session', { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await request('session', { headers: { origin, 'sec-fetch-site': 'cross-site' } })).status, 403);
  const session = await (await request('session', { headers: { origin } })).json();
  assert.equal(session.nativeReady, true);
  const headers = { origin, 'content-type': 'application/json', 'x-local-token': session.token };
  assert.equal((await request('scan', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: '{}' })).status, 403);
  assert.equal((await request('scan', { method: 'POST', headers, body: JSON.stringify({ url: 'https://evil.example' }) })).status, 400);
  assert.equal((await request('intelligence', { method: 'POST', headers, body: JSON.stringify({ ips: ['127.0.0.1'] }) })).status, 400);
  assert.equal((await request('scan', { method: 'POST', headers, body: '{}' })).status, 200);
  assert.equal((await request('intelligence', { method: 'POST', headers, body: JSON.stringify({ ips: ['1.1.1.1', '2606:4700:4700::1111'] }) })).status, 200);
  assert.equal(scans, 1); assert.equal(queries, 1);
});

test('browser cancellation aborts local subprocess work', async t => {
  let aborted;
  const canceled = new Promise(resolve => { aborted = resolve; });
  const middleware = createLocalBridge({ prepare: async () => ({ ready: true }), collect: async ({ signal }) => new Promise(resolve => signal.addEventListener('abort', () => { aborted(); resolve({ canceled: true }); }, { once: true })) });
  const server = createServer((req, res) => middleware(req, res, () => res.end()));
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;
  const session = await (await fetch(`${origin}/api/local/session`, { headers: { origin } })).json();
  const controller = new AbortController();
  const request = fetch(`${origin}/api/local/scan`, { method: 'POST', headers: { origin, 'content-type': 'application/json', 'x-local-token': session.token }, body: '{}', signal: controller.signal }).catch(() => {});
  await new Promise(resolve => setTimeout(resolve, 50)); controller.abort();
  await Promise.race([canceled, new Promise((_, reject) => setTimeout(() => reject(new Error('work not canceled')), 1000))]);
  await request;
});

test('local tokens expire after 30 minutes and can be renewed', async t => {
  let time = 1_000;
  const middleware = createLocalBridge({ prepare: async () => ({ ready: true }), collect: async () => ({ ok: true }), now: () => time });
  const server = createServer((req, res) => middleware(req, res, () => res.end()));
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;
  const getSession = async () => (await fetch(`${origin}/api/local/session`, { headers: { origin } })).json();
  const scan = token => fetch(`${origin}/api/local/scan`, { method: 'POST', headers: { origin, 'content-type': 'application/json', 'x-local-token': token }, body: '{}' });
  const session = await getSession();
  assert.equal(session.expiresAt, time + 30 * 60 * 1000);
  assert.equal((await scan(session.token)).status, 200);
  time += 30 * 60 * 1000;
  assert.equal((await scan(session.token)).status, 403);
  const renewed = await getSession();
  assert.notEqual(renewed.token, session.token);
  assert.equal((await scan(renewed.token)).status, 200);
});

test('parseStunBindingResponse validates RFC 5389 transaction ID and XOR-MAPPED-ADDRESS', () => {
  const txId = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
  const cookie = Buffer.from([0x21, 0x12, 0xa4, 0x42]);
  const makeResponse = (ipBytes, id = txId) => {
    const buf = Buffer.alloc(32);
    buf.writeUInt16BE(0x0101, 0);
    buf.writeUInt16BE(12, 2);
    cookie.copy(buf, 4);
    id.copy(buf, 8);
    buf.writeUInt16BE(0x0020, 20); // XOR-MAPPED-ADDRESS
    buf.writeUInt16BE(8, 22);
    buf[25] = 0x01; // IPv4
    buf.writeUInt16BE(3478 ^ 0x2112, 26);
    for (let i = 0; i < 4; i += 1) buf[28 + i] = ipBytes[i] ^ cookie[i];
    return buf;
  };
  assert.deepEqual(parseStunBindingResponse(makeResponse([8, 8, 8, 8]), txId), { addressFamily: 'IPv4', hasPublicAddress: true });
  assert.deepEqual(parseStunBindingResponse(makeResponse([192, 168, 1, 2]), txId), { hasPublicAddress: false });
  assert.equal(parseStunBindingResponse(makeResponse([8, 8, 8, 8], Buffer.alloc(12)), txId), null);
});

test('parseGeoProvider parses ipquery.io, ipwho.is, ipinfo.io, geojs.io, and ip.sb and rejects mismatched IPs', () => {
  const query = parseGeoProvider('ipquery.io', '8.8.8.8', { ip: '8.8.8.8', isp: { asn: 'AS15169', org: 'Google LLC', isp: 'Google LLC' }, location: { country_code: 'US', city: 'Mountain View', timezone: 'America/Los_Angeles' } });
  assert.equal(query.source, 'ipquery.io');
  assert.equal(query.countryCode, 'US');
  assert.equal(query.asn, 'AS15169');
  assert.equal(query.timeZone, 'America/Los_Angeles');

  const who = parseGeoProvider('ipwho.is', '1.1.1.1', { success: true, ip: '1.1.1.1', country_code: 'AU', city: 'Sydney', timezone: { id: 'Australia/Sydney' }, connection: { asn: 13335, org: 'Cloudflare' } });
  assert.equal(who.source, 'ipwho.is');
  assert.equal(who.countryCode, 'AU');
  assert.equal(who.asn, 'AS13335');

  const info = parseGeoProvider('ipinfo.io', '1.1.1.1', { ip: '1.1.1.1', country: 'AU', city: 'Brisbane', timezone: 'Australia/Brisbane', org: 'AS13335 Cloudflare, Inc.' });
  assert.equal(info.source, 'ipinfo.io');
  assert.equal(info.asn, 'AS13335');
  assert.equal(info.organization, 'Cloudflare, Inc.');
  assert.equal(info.timeZone, 'Australia/Brisbane');

  const geojs = parseGeoProvider('geojs.io', '8.8.8.8', { ip: '8.8.8.8', country_code: 'US', asn: 15169, organization_name: 'Google LLC', timezone: 'America/Chicago' });
  assert.equal(geojs.source, 'geojs.io');
  assert.equal(geojs.asn, 'AS15169');
  assert.equal(geojs.organization, 'Google LLC');

  const sb = parseGeoProvider('ip.sb', '1.1.1.1', { ip: '1.1.1.1', country_code: 'AU', city: 'Sydney', asn: 13335, asn_organization: 'Cloudflare, Inc.' });
  assert.equal(sb.source, 'ip.sb');
  assert.equal(sb.asn, 'AS13335');
  assert.equal(sb.organization, 'Cloudflare, Inc.');

  assert.equal(parseGeoProvider('ipinfo.io', '1.1.1.1', { ip: '8.8.8.8', country: 'US' }), null);
  assert.equal(parseGeoProvider('ipwho.is', '1.1.1.1', { success: false, ip: '1.1.1.1', country_code: 'AU' }), null);

  const pc = parseGeoProvider('proxycheck.io', '8.8.8.8', {
    status: 'ok',
    '8.8.8.8': { isocode: 'US', city: 'Mountain View', timezone: 'America/Los_Angeles', asn: 'AS15169', provider: 'Google LLC', proxy: 'no', type: 'Residential', risk: 12, devices: { subnet: 3 } },
  });
  assert.equal(pc.networkType, '住宅 / 家宽');
  assert.equal(pc.puritySignals.score, 12);
  assert.equal(pc.puritySignals.subnetDevices, 3);

  const merged = mergeGeoResults([
    parseGeoProvider('ipquery.io', '8.8.8.8', {
      ip: '8.8.8.8',
      isp: { asn: 'AS15169', org: 'Google LLC' },
      location: { country_code: 'US', city: 'Mountain View', timezone: 'America/Los_Angeles' },
      risk: { is_mobile: false, is_vpn: false, is_tor: false, is_proxy: true, is_datacenter: false, risk_score: 68 },
    }),
    pc,
  ]);
  assert.equal(merged.networkType, '住宅 / 家宽');
  assert.equal(merged.geoConsensus.sourceCount, 2);
  assert.equal(merged.geoConsensus.consistent, true);
  assert.equal(merged.purity.score, 68);
  assert.equal(merged.purity.isProxy, true);
  assert.equal(merged.privacy.status, 'complete');
  assert.equal(merged.privacy.proxy, true);
  assert.equal(merged.privacy.vpn, false);
});

test('parseWindowsProxy parses unified and per-protocol Windows proxy strings without leaking secrets', () => {
  const unified = parseWindowsProxy({
    proxyEnable: 1,
    proxyServer: '127.0.0.1:7897',
    proxyOverride: 'localhost;127.*;<local>',
    autoConfigUrl: 'https://example.com/private.pac?token=secret-token',
    autoDetect: true,
  });
  assert.equal(unified.find(r => r[0] === 'HTTP 代理')[1], '127.0.0.1:7897');
  assert.equal(unified.find(r => r[0] === 'HTTPS 代理')[1], '127.0.0.1:7897');
  assert.equal(unified.find(r => r[0] === '自动代理发现')[1], '已开启');
  assert.equal(unified.find(r => r[0] === '代理绕过')[1], 'localhost, 127.*, <local>');
  assert.ok(!JSON.stringify(unified).includes('secret-token'));

  const perProto = parseWindowsProxy({
    proxyEnable: 1,
    proxyServer: 'http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892',
  });
  assert.equal(perProto.find(r => r[0] === 'HTTP 代理')[1], '127.0.0.1:7890');
  assert.equal(perProto.find(r => r[0] === 'HTTPS 代理')[1], '127.0.0.1:7891');
  assert.equal(perProto.find(r => r[0] === 'SOCKS 代理')[1], '127.0.0.1:7892');

  const disabled = parseWindowsProxy({ proxyEnable: 0, proxyServer: '127.0.0.1:7897' });
  assert.equal(disabled.find(r => r[0] === 'HTTPS 代理')[1], '未配置');
});
