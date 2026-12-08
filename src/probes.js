import { buildReport, enrichWebRTC } from './report.js';

export const IPV4_TARGET = 'https://api.ipify.org?format=json';
export const IPV6_TARGET = 'https://api6.ipify.org?format=json';
export const STUN_TARGET = 'stun:stun.cloudflare.com:3478';

function abortError() { return new DOMException('检测已取消', 'AbortError'); }
function throwIfAborted(signal) { if (signal?.aborted) throw abortError(); }
function probeError(reason, message, details = {}) { return Object.assign(new Error(message), { reason, ...details }); }

export function isPublicIPv4(value) {
  if (typeof value !== 'string' || !/^\d+\.\d+\.\d+\.\d+$/.test(value)) return false;
  const parts = value.split('.');
  const octets = parts.map(Number);
  if (octets.some((part, index) => part > 255 || String(part) !== parts[index])) return false;
  const [a, b, c] = octets;
  return !(a === 0 || a === 10 || a === 127 || a >= 224
    || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
    || (a === 192 && b === 0 && [0, 2].includes(c)) || (a === 192 && b === 88 && c === 99)
    || (a === 198 && [18, 19].includes(b))
    || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
}

export function isPublicIPv6(value) {
  if (typeof value !== 'string' || !value.includes(':') || value.includes('%')) return false;
  try {
    const normalized = new URL(`http://[${value}]/`).hostname.slice(1, -1).toLowerCase();
    const first = Number.parseInt(normalized.split(':')[0], 16);
    const second = Number.parseInt(normalized.split(':')[1] || '0', 16);
    return first >= 0x2000 && first <= 0x3fff
      && !(first === 0x2001 && (second === 0xdb8 || second <= 0x1ff))
      && !(first === 0x3fff && second <= 0x0fff);
  } catch { return false; }
}

async function requestJSON(url, { signal, timeoutMs = 9000, ...options } = {}) {
  throwIfAborted(signal);
  const controller = new AbortController();
  const cancel = () => controller.abort();
  signal?.addEventListener('abort', cancel, { once: true });
  const timer = setTimeout(cancel, timeoutMs);
  try {
    const response = await fetch(url, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', ...options, signal: controller.signal });
    if (!response.ok) throw probeError('http_error', '检测节点返回异常', { httpStatus: response.status });
    try { return await response.json(); }
    catch (error) {
      if (error instanceof SyntaxError) throw probeError('invalid_response', '检测节点响应无效');
      throw error;
    }
  } catch (error) {
    if (signal?.aborted) throw abortError();
    if (controller.signal.aborted) throw probeError('timeout', '请求超时');
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', cancel);
  }
}

async function addressSample(target, family, { signal, sessionId } = {}) {
  const started = performance.now();
  const date = new Date().toISOString();
  const base = { target, addressFamily: family, date, sessionId };
  try {
    const data = await requestJSON(`${target}&nonce=${globalThis.crypto.randomUUID()}`, { signal, timeoutMs: 7500 });
    const valid = family === 'IPv4' ? isPublicIPv4(data?.ip) : isPublicIPv6(data?.ip);
    if (!valid) throw probeError('invalid_response', '响应未包含有效公网地址');
    return { ...base, status: 'complete', ip: data.ip, durationMs: performance.now() - started };
  } catch (error) {
    throwIfAborted(signal);
    const reason = ['timeout', 'http_error', 'invalid_response'].includes(error?.reason) ? error.reason : 'network_or_browser_error';
    const errors = { timeout: '请求超时', http_error: '检测节点返回异常', invalid_response: '检测节点响应无效', network_or_browser_error: '请求失败或被浏览器限制' };
    return {
      ...base, status: 'failed', reason, error: errors[reason], durationMs: performance.now() - started,
      ...(reason === 'http_error' && Number.isInteger(error.httpStatus) ? { httpStatus: error.httpStatus } : {}),
    };
  }
}

function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    throwIfAborted(signal);
    const abort = () => { clearTimeout(timer); reject(abortError()); };
    const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve(); }, ms);
    signal?.addEventListener('abort', abort, { once: true });
  });
}

export function utcOffset(date = new Date()) {
  const minutes = -date.getTimezoneOffset();
  return `UTC${minutes >= 0 ? '+' : '-'}${String(Math.floor(Math.abs(minutes) / 60)).padStart(2, '0')}:${String(Math.abs(minutes) % 60).padStart(2, '0')}`;
}

/** No getUserMedia call: this only gathers ICE candidates for a data channel. */
export async function collectWebRTC({ signal, sessionId = globalThis.crypto.randomUUID(), timeoutMs = 8000 } = {}) {
  throwIfAborted(signal);
  const started = performance.now();
  const startedAt = new Date().toISOString();
  const base = { startedAt, sessionId, target: STUN_TARGET, candidates: [] };
  if (typeof RTCPeerConnection === 'undefined') return {
    ...base, date: new Date().toISOString(), status: 'unsupported', termination: 'unsupported',
    durationMs: performance.now() - started, gatheringState: 'unavailable', hostCandidateCount: 0, mdnsHostCount: 0, publicCandidateCount: 0, iceErrorCodes: [],
  };
  return new Promise((resolve, reject) => {
    let pc, timer, finished = false, hostCandidateCount = 0, mdnsHostCount = 0;
    const candidates = [];
    const iceErrorCodes = new Set();
    const finish = (termination, error) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      const gatheringState = pc ? pc.iceGatheringState || 'unknown' : 'unavailable';
      if (pc) { pc.onicecandidate = null; pc.onicegatheringstatechange = null; pc.onicecandidateerror = null; pc.close(); }
      if (signal?.aborted) { reject(abortError()); return; }
      resolve({
        ...base, date: new Date().toISOString(), status: candidates.length ? 'complete' : termination === 'setup_failed' ? 'failed' : 'incomplete',
        termination, durationMs: performance.now() - started, gatheringState,
        candidates, hostCandidateCount, mdnsHostCount, publicCandidateCount: candidates.length, iceErrorCodes: [...iceErrorCodes],
        ...(error ? { error } : {}),
      });
    };
    const abort = () => finish('cancelled');
    signal?.addEventListener('abort', abort, { once: true });
    timer = setTimeout(() => finish('timeout'), timeoutMs);
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: STUN_TARGET }], iceCandidatePoolSize: 0 });
      pc.onicecandidate = ({ candidate }) => {
        if (!candidate) { finish('ice_complete'); return; }
        const parts = candidate.candidate?.split(/\s+/) || [];
        const type = candidate.type || parts[parts.indexOf('typ') + 1];
        const address = candidate.address || parts[4];
        if (type === 'host') {
          hostCandidateCount += 1;
          if (typeof address === 'string' && address.toLowerCase().endsWith('.local')) mdnsHostCount += 1;
          return;
        }
        const addressFamily = isPublicIPv4(address) ? 'IPv4' : isPublicIPv6(address) ? 'IPv6' : null;
        if (!['srflx', 'relay'].includes(type) || !addressFamily || candidates.some(item => item.type === type && item.address === address)) return;
        candidates.push({ type, address, addressFamily, protocol: candidate.protocol || parts[2]?.toLowerCase(), date: new Date().toISOString(), sessionId, target: STUN_TARGET });
      };
      pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') finish('ice_complete'); };
      pc.onicecandidateerror = event => {
        // Codes are diagnostic hints only; avoid retaining local addresses or raw error text.
        if (Number.isInteger(event.errorCode) && event.errorCode >= 100 && event.errorCode <= 999 && iceErrorCodes.size < 8) iceErrorCodes.add(event.errorCode);
      };
      pc.createDataChannel('environment-check');
      pc.createOffer().then(offer => { if (!finished) return pc.setLocalDescription(offer); }).catch(() => finish('setup_failed', '浏览器无法完成地址采集'));
    } catch { finish('setup_failed', '浏览器无法启动 WebRTC 检测'); }
  });
}

export async function collectBrowser({ signal, sessionId = globalThis.crypto.randomUUID() } = {}) {
  throwIfAborted(signal);
  const started = performance.now();
  const startedAt = new Date().toISOString();
  const ipv4 = (async () => {
    const samples = [];
    for (let index = 0; index < 3; index += 1) {
      if (index) await delay(300, signal);
      samples.push(await addressSample(IPV4_TARGET, 'IPv4', { signal, sessionId }));
    }
    return { samples, durationMs: performance.now() - started };
  })();
  const [v4, ipv6, webRTC] = await Promise.all([
    ipv4, addressSample(IPV6_TARGET, 'IPv6', { signal, sessionId }), collectWebRTC({ signal, sessionId }),
  ]);
  const first = v4.samples.find(sample => sample.status === 'complete') || v4.samples[0];
  return {
    sessionId, startedAt, date: new Date().toISOString(),
    source: { id: 'web', name: '浏览器', ...first }, samples: v4.samples, durationMs: v4.durationMs,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone, utcOffset: utcOffset(),
    language: navigator.language, languages: [...navigator.languages], ipv6, webRTC,
  };
}

/** Local bridge exchanges stay same-origin. Only public observed IPs go to geolocation. */
export async function runDetection({ signal, onPhase = () => {} } = {}) {
  onPhase('连接本机检测服务…');
  let session, bridgeError;
  try { session = await requestJSON('/api/local/session', { signal, timeoutMs: 55000 }); }
  catch { throwIfAborted(signal); bridgeError = '本机检测服务未连接'; }
  const sessionId = globalThis.crypto.randomUUID();
  const localRequest = (path, body, timeoutMs = 30000) => requestJSON(`/api/local/${path}`, {
    signal, timeoutMs, method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-Token': session.token }, body: JSON.stringify(body),
  });
  onPhase('检测出口与设备环境…');
  const nativePromise = session?.token
    ? localRequest('scan', {}).catch(error => { throwIfAborted(signal); return { errors: [{ scope: 'native', message: error.message === '请求超时' ? '本机采集超时' : '本机采集失败' }] }; })
    : Promise.resolve({ errors: [{ scope: 'native', message: bridgeError || '本机检测服务未连接' }] });
  const [browser, native] = await Promise.all([collectBrowser({ signal, sessionId }), nativePromise]);
  native.sources?.forEach(source => { source.sessionId = sessionId; });
  const ips = [...new Set([
    browser.source?.ip, ...(native.sources || []).filter(source => source.status === 'complete').map(source => source.ip),
    ...browser.webRTC.candidates.map(candidate => candidate.address), browser.ipv6?.ip,
  ].filter(ip => isPublicIPv4(ip) || isPublicIPv6(ip)))].slice(0, 5);
  let intelligence = {};
  if (session?.token && ips.length) {
    onPhase('核实 IP 归属…');
    try { intelligence = await localRequest('intelligence', { ips }, 25000); }
    catch (error) {
      throwIfAborted(signal);
      const detail = error?.httpStatus ? `HTTP ${error.httpStatus}` : (error?.reason || 'network_error');
      intelligence = { errors: [{ scope: 'intelligence', message: `IP 归属接口请求失败（${detail}）` }] };
    }
  }
  throwIfAborted(signal);
  return buildReport({ browser, native, intelligence });
}

/** Retry WebRTC and re-query geolocation for any public candidates so regional risk flags stay accurate. */
export async function retryWebRTCProbe({ signal, sessionId } = {}) {
  const result = await collectWebRTC({ signal, sessionId });
  throwIfAborted(signal);
  const ips = [...new Set(
    (result.candidates || []).map(candidate => candidate.address).filter(ip => isPublicIPv4(ip) || isPublicIPv6(ip)),
  )].slice(0, 5);
  if (!ips.length) return result;
  try {
    const session = await requestJSON('/api/local/session', { signal, timeoutMs: 15000 });
    if (session?.token) {
      const intelligence = await requestJSON('/api/local/intelligence', {
        signal,
        timeoutMs: 25000,
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Local-Token': session.token },
        body: JSON.stringify({ ips }),
      });
      throwIfAborted(signal);
      return enrichWebRTC(result, intelligence);
    }
  } catch {
    throwIfAborted(signal);
  }
  return result;
}
