import { request } from 'node:http';
import { lstat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const PATHS = new Set(['/version', '/configs', '/rules', '/proxies', '/connections']);
const PROBE_HOSTS = new Set(['api.ipify.org', 'api6.ipify.org', 'api64.ipify.org']);
const CLIENT = 'Clash Verge / Mihomo';
const safeLabel = value => typeof value !== 'string' ? ''
  : /:\/\/|@|(?:token|secret|password)=/i.test(value) ? '节点名称已隐藏'
  : value.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 120);

function unavailable(error, checkedAt = new Date().toISOString(), capabilities = null) {
  return {
    status: 'unavailable', client: CLIENT, nodes: [], basis: 'configuration', rule: null, checkedAt, observations: [], error,
    ...(capabilities ? { capabilities } : {}),
  };
}

// These are local app-owned Unix sockets (macOS/Linux) or Named Pipes (Windows),
// never a URL supplied by a web page.
async function discoverSocket() {
  if (process.platform === 'win32') {
    const pipePath = '\\\\.\\pipe\\verge-mihomo';
    try {
      await getJSON(pipePath, '/version');
      return { path: pipePath };
    } catch {
      return { error: '未找到可读取的代理接口' };
    }
  }
  const uid = process.getuid?.();
  const candidates = [...new Set([
    Number.isInteger(uid) && `/var/run/clash-verge-service/users/${uid}/verge-mihomo.sock`,
    join(tmpdir(), 'verge-mihomo.sock'),
    '/tmp/verge-mihomo.sock',
  ].filter(Boolean))];
  let denied = false;
  for (const path of candidates) {
    try {
      const info = await lstat(path);
      if (info.isSocket() && !info.isSymbolicLink() && [0, uid].includes(info.uid)) return { path };
    } catch (error) { if (['EACCES', 'EPERM'].includes(error.code)) denied = true; }
  }
  return { error: denied ? '没有读取代理接口的权限' : '未找到可读取的代理接口' };
}

function getJSON(socketPath, path, signal) {
  if (!PATHS.has(path)) return Promise.reject(new Error('UNSUPPORTED_PATH'));
  return new Promise((resolve, reject) => {
    const req = request({ socketPath, path, method: 'GET', signal, headers: { Accept: 'application/json' } }, res => {
      if (res.statusCode !== 200) { res.resume(); reject(new Error('CONTROLLER_UNAVAILABLE')); return; }
      let size = 0, body = '';
      res.setEncoding('utf8');
      res.on('data', chunk => {
        size += Buffer.byteLength(chunk);
        if (size > 1024 * 1024) req.destroy(new Error('RESPONSE_TOO_LARGE'));
        else body += chunk;
      });
      res.on('end', () => {
        try { resolve(JSON.parse(body)); } catch { reject(new Error('INVALID_JSON')); }
      });
      res.on('error', reject);
    });
    // Socket timeout alone does not bound a slowly streaming response.
    const timer = setTimeout(() => req.destroy(new Error('CONTROLLER_TIMEOUT')), 1500);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
    req.end();
  });
}

/** Resolve the running default configuration, not a measured request's route. */
export function resolveDefaultChain({ configs, rules, proxies }, checkedAt = new Date().toISOString()) {
  const baseCaps = {
    ipv6: typeof configs?.ipv6 === 'boolean' ? configs.ipv6 : null,
    tun: typeof configs?.tun?.enable === 'boolean' ? configs.tun.enable : null,
    udp: null,
    udpDisabledNodes: [],
  };
  if (configs?.mode !== 'rule') return unavailable('当前代理未使用规则模式', checkedAt, baseCaps);
  const match = Array.isArray(rules?.rules) ? rules.rules.find(item => item?.type === 'Match' && item.disabled !== true) : null;
  if (!match || typeof match.proxy !== 'string' || !match.proxy) return unavailable('没有可读取的默认代理规则', checkedAt, baseCaps);
  const map = proxies?.proxies;
  if (!map || typeof map !== 'object' || Array.isArray(map)) return unavailable('未能读取默认节点信息', checkedAt, baseCaps);
  const visited = new Set();
  const udpFlags = [];
  const udpDisabledNodes = [];
  const visit = (name, depth = 0) => {
    if (depth > 12 || visited.has(name)) throw new Error('代理配置存在循环或过长的依赖');
    const item = map[name];
    if (!item || typeof item.type !== 'string') throw new Error('默认规则指向的节点未能读取');
    visited.add(name);
    // A group selection is configuration. Never choose the first candidate in
    // a load-balancing group or substitute GLOBAL.now while in rule mode.
    if (Array.isArray(item.all)) {
      if (typeof item.now !== 'string' || !item.now) throw new Error('默认策略没有固定选中的节点');
      return visit(item.now, depth + 1);
    }
    const label = safeLabel(name);
    if (typeof item.udp === 'boolean') {
      udpFlags.push(item.udp);
      if (item.udp === false) udpDisabledNodes.push(label);
    }
    const dependency = item['dialer-proxy'];
    const preceding = typeof dependency === 'string' && dependency ? visit(dependency, depth + 1) : [];
    return [...preceding, { name: label, type: safeLabel(item.type) }];
  };
  try {
    const nodes = visit(match.proxy);
    const capabilities = {
      ...baseCaps,
      udp: udpDisabledNodes.length > 0 ? false : udpFlags.length === nodes.length && udpFlags.length > 0 ? true : null,
      udpDisabledNodes,
    };
    return { status: 'complete', client: CLIENT, nodes, capabilities, basis: 'configuration', rule: { type: 'Match', target: safeLabel(match.proxy) }, checkedAt, observations: [] };
  } catch (error) { return unavailable(error.message, checkedAt, baseCaps); }
}

/** Only retain recent probe targets; never retain unrelated browsing records. */
export function selectProbeObservations(data, checkedAt = new Date().toISOString()) {
  const now = Date.parse(checkedAt);
  if (!Number.isFinite(now) || !Array.isArray(data?.connections)) return [];
  return data.connections.filter(connection => {
    const host = connection?.metadata?.host;
    const start = Date.parse(connection?.start);
    return PROBE_HOSTS.has(host) && Number.isFinite(start) && start <= now && now - start <= 30_000
      && Array.isArray(connection.chains) && connection.chains.length > 0;
  }).slice(0, 12).map(connection => ({
    target: connection.metadata.host,
    nodes: connection.chains.filter(name => typeof name === 'string').slice(0, 12).map(safeLabel),
    startedAt: connection.start,
    basis: 'target-connection',
    // HTTPS nonces are not visible in the proxy metadata; process names may
    // also be empty or shared. A target match cannot identify a report role.
    associatedWithCurrentScan: false,
  }));
}

export async function collectProxyChain({ signal, expectedPort } = {}) {
  const checkedAt = new Date().toISOString();
  if (signal?.aborted) return unavailable('检测已取消', checkedAt);
  try {
    const socket = await discoverSocket();
    if (!socket.path) return unavailable(socket.error, checkedAt);
    const [version, configs, rules, proxies] = await Promise.all(['/version', '/configs', '/rules', '/proxies'].map(path => getJSON(socket.path, path, signal)));
    if (version?.meta !== true || typeof version.version !== 'string') return unavailable('当前代理接口暂不支持读取节点', checkedAt);
    if (Number.isInteger(expectedPort) && !['mixed-port', 'port', 'socks-port'].some(key => configs?.[key] === expectedPort)) return unavailable('代理核心端口与系统代理不一致', checkedAt);
    const chain = resolveDefaultChain({ configs, rules, proxies }, checkedAt);
    // This optional snapshot is kept separate from both the configured path
    // and each browser/native/curl sample. It cannot upgrade their evidence.
    try { chain.observations = selectProbeObservations(await getJSON(socket.path, '/connections', signal), new Date().toISOString()); }
    catch { /* A configuration remains readable when connection telemetry fails. */ }
    return chain;
  } catch (error) {
    const detail = {
      CONTROLLER_TIMEOUT: '读取代理接口超时',
      RESPONSE_TOO_LARGE: '代理节点过多，暂时无法读取',
      INVALID_JSON: '代理接口返回的数据无法识别',
      CONTROLLER_UNAVAILABLE: '代理接口拒绝了读取请求',
    }[error.message];
    return unavailable(signal?.aborted ? '检测已取消' : ['EACCES', 'EPERM'].includes(error.code) ? '没有读取代理接口的权限' : detail || '代理接口未响应，请确认代理软件正在运行', checkedAt);
  }
}
