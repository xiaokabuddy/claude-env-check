import { randomBytes, timingSafeEqual } from 'node:crypto';
import { collectIntelligence, collectLocal, isPublicIP, prepareNative, PROBE_TARGET } from './local-collector.mjs';

const loopback = address => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(address);
export function authorizedOrigin(req) {
  if (!loopback(req.socket?.remoteAddress)) return false;
  let host;
  try { host = new URL(`http://${req.headers.host}`); } catch { return false; }
  if (!['localhost', '127.0.0.1', '[::1]'].includes(host.hostname) || host.username || host.password) return false;
  const origin = req.headers.origin;
  if (origin && origin !== host.origin) return false;
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') return false;
  return origin === host.origin || site === 'same-origin';
}

function respond(res, code, object) {
  if (res.destroyed) return;
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin' });
  res.end(JSON.stringify(object));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0, body = '';
    req.on('data', chunk => { size += chunk.length; if (size > 4096) reject(new Error('BODY_TOO_LARGE')); else body += chunk; });
    req.on('end', () => { try { resolve(JSON.parse(body || '{}')); } catch { reject(new Error('INVALID_JSON')); } });
    req.on('error', reject);
  });
}

export function createLocalBridge({ collect = collectLocal, intelligence = collectIntelligence, prepare = prepareNative, now = Date.now } = {}) {
  const sessions = new Map();
  const expire = () => { for (const [token, expires] of sessions) if (expires <= now()) sessions.delete(token); };
  let scanning = false, querying = false;
  return async function middleware(req, res, next) {
    const path = req.url?.split('?')[0];
    if (!path?.startsWith('/api/local/')) return next();
    if (!authorizedOrigin(req)) return respond(res, 403, { error: '仅允许本机同源请求' });
    if (path === '/api/local/session' && req.method === 'GET') {
      const native = await prepare();
      expire();
      while (sessions.size >= 20) sessions.delete(sessions.keys().next().value);
      const token = randomBytes(32).toString('base64url'), expiresAt = now() + 30 * 60 * 1000;
      sessions.set(token, expiresAt);
      return respond(res, 200, { token, expiresAt, ready: true, nativeReady: native.ready, probe: { url: PROBE_TARGET, target: PROBE_TARGET, addressFamily: 'IPv4' } });
    }
    if (!['/api/local/scan', '/api/local/intelligence'].includes(path)) return respond(res, 404, { error: '接口不存在' });
    if (req.method !== 'POST') return respond(res, 405, { error: '请求方法不支持' });
    const supplied = req.headers['x-local-token'];
    expire();
    const matching = typeof supplied === 'string' && [...sessions.keys()].some(token => Buffer.byteLength(supplied) === Buffer.byteLength(token) && timingSafeEqual(Buffer.from(supplied), Buffer.from(token)));
    if (!matching) return respond(res, 403, { error: '本地会话无效或过期，请重新检测' });
    if (!req.headers['content-type']?.startsWith('application/json')) return respond(res, 415, { error: '需要 JSON 请求' });
    const controller = new AbortController();
    const abort = () => { if (!res.writableEnded) controller.abort(); };
    res.on('close', abort);
    let activeKind;
    try {
      const body = await readBody(req);
      if (!body || Array.isArray(body) || typeof body !== 'object') return respond(res, 400, { error: '请求参数无效' });
      if (path === '/api/local/scan') {
        if (Object.keys(body).length) return respond(res, 400, { error: '不支持自定义检测目标' });
        if (scanning) return respond(res, 429, { error: '检测已在进行中' });
        scanning = true; activeKind = 'scan';
        respond(res, 200, await collect({ signal: controller.signal }));
      } else {
        if (Object.keys(body).some(key => key !== 'ips') || !Array.isArray(body.ips) || body.ips.length > 5 || body.ips.some(ip => typeof ip !== 'string' || !isPublicIP(ip))) return respond(res, 400, { error: '只接受最多 5 个有效公网 IP 地址' });
        if (querying) return respond(res, 429, { error: '情报查询已在进行中' });
        querying = true; activeKind = 'intelligence';
        respond(res, 200, await intelligence([...new Set(body.ips)], { signal: controller.signal }));
      }
    } catch { respond(res, 400, { error: controller.signal.aborted ? '已取消检测' : '本地采集未能完成' }); }
    finally {
      if (activeKind === 'scan') scanning = false;
      if (activeKind === 'intelligence') querying = false;
      res.off('close', abort);
    }
  };
}

export function localBridgePlugin() {
  return {
    name: 'local-readonly-diagnostics',
    configResolved(config) {
      const bind = config.command === 'serve' && config.isPreview ? config.preview.host : config.server.host;
      if (!['127.0.0.1', 'localhost', '::1'].includes(bind)) throw new Error('本地检测服务必须仅绑定回环地址');
    },
    configureServer(server) { server.middlewares.use(createLocalBridge()); },
    configurePreviewServer(server) { server.middlewares.use(createLocalBridge()); },
  };
}
