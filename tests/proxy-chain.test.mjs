import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveDefaultChain, selectProbeObservations } from '../server/proxy-chain.mjs';

const checkedAt = '2026-12-03T06:00:00.000Z';
const fixture = () => ({
  configs: { mode: 'rule' },
  rules: { rules: [{ type: 'Match', proxy: 'FIXED' }] },
  proxies: { proxies: {
    GLOBAL: { type: 'Selector', now: 'DIRECT', all: ['DIRECT', 'FIXED'] },
    DIRECT: { type: 'Direct' },
    FIXED: { type: 'Socks5', 'dialer-proxy': 'UPSTREAM', password: 'never-return-this' },
    UPSTREAM: { type: 'Shadowsocks', password: 'another-private-value' },
  } },
});

test('default chain uses Match and dialer order, not unrelated GLOBAL selection', () => {
  const result = resolveDefaultChain(fixture(), checkedAt);
  assert.equal(result.status, 'complete');
  assert.equal(result.basis, 'configuration');
  assert.deepEqual(result.nodes, [{ name: 'UPSTREAM', type: 'Shadowsocks' }, { name: 'FIXED', type: 'Socks5' }]);
  assert.deepEqual(result.rule, { type: 'Match', target: 'FIXED' });
  assert.deepEqual(result.observations, []);
  assert.ok(!JSON.stringify(result).includes('private'));
  assert.ok(!JSON.stringify(result).includes('never-return'));
});

test('selected groups are followed; unselected load balancers remain unknown', () => {
  const data = fixture();
  data.rules.rules[0].proxy = 'SELECT';
  data.proxies.proxies.SELECT = { type: 'Selector', now: 'FIXED', all: ['FIXED', 'DIRECT'] };
  assert.equal(resolveDefaultChain(data).nodes.at(-1).name, 'FIXED');
  data.proxies.proxies.SELECT = { type: 'LoadBalance', all: ['FIXED', 'DIRECT'] };
  assert.equal(resolveDefaultChain(data).status, 'unavailable');
});

test('missing Match, wrong active mode, missing nodes and dependency loops do not invent paths', () => {
  const noMatch = fixture(); noMatch.rules.rules = [];
  const global = fixture(); global.configs.mode = 'global';
  const missing = fixture(); delete missing.proxies.proxies.FIXED;
  const cycle = fixture(); cycle.proxies.proxies.UPSTREAM['dialer-proxy'] = 'FIXED';
  for (const value of [noMatch, global, missing, cycle]) {
    const result = resolveDefaultChain(value, checkedAt);
    assert.equal(result.status, 'unavailable');
    assert.deepEqual(result.nodes, []);
    assert.ok(result.error);
  }
});

test('target telemetry is recent, separated, and never attributed to a scan role', () => {
  const connection = { start: '2026-12-03T05:59:50.000Z', chains: ['FIXED'], metadata: { host: 'api.ipify.org', process: 'browser', sourceIP: '127.0.0.1', secret: 'private' } };
  const result = selectProbeObservations({ connections: [
    connection,
    { ...connection, metadata: { host: 'private-user-site.example' } },
    { ...connection, start: '2026-12-03T05:58:00.000Z' },
    { ...connection, start: '2026-12-03T06:01:00.000Z' },
  ] }, checkedAt);
  assert.equal(result.length, 1);
  assert.equal(result[0].associatedWithCurrentScan, false);
  assert.equal(result[0].basis, 'target-connection');
  assert.ok(!JSON.stringify(result).includes('private'));
  assert.ok(!JSON.stringify(result).includes('browser'));
  assert.ok(!JSON.stringify(result).includes('127.0.0.1'));
});

test('capabilities capture Mihomo ipv6, tun, and node udp flags without leaking secrets', () => {
  const data = fixture();
  data.configs.ipv6 = false;
  data.configs.tun = { enable: true };
  data.proxies.proxies.UPSTREAM.udp = true;
  data.proxies.proxies.FIXED.udp = false;
  const result = resolveDefaultChain(data, checkedAt);
  assert.equal(result.status, 'complete');
  assert.deepEqual(result.capabilities, { ipv6: false, tun: true, udp: false, udpDisabledNodes: ['FIXED'] });
  data.proxies.proxies.FIXED.udp = true;
  assert.equal(resolveDefaultChain(data, checkedAt).capabilities.udp, true);
});
