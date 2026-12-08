import { execFile } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { access, chmod, mkdir, readFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { collectProxyChain } from './proxy-chain.mjs';

export const PROBE_TARGET = 'https://api.ipify.org?format=json';
const isWindows = process.platform === 'win32';
const CURL_BIN = isWindows ? 'curl.exe' : '/usr/bin/curl';
const here = dirname(fileURLToPath(import.meta.url));
let nativePromise;

export function execute(file, args, { signal, timeout = 15_000, env = process.env } = {}) {
  return new Promise((resolve, reject) => {
    execFile(file, args, { signal, timeout, maxBuffer: 512 * 1024, encoding: 'utf8', env }, (error, stdout) => {
      // stderr and command strings may contain proxy credentials: never propagate them.
      if (error) reject(Object.assign(new Error(error.name === 'AbortError' ? '已取消' : '采集失败或超时'), { code: error.name === 'AbortError' ? 'ABORTED' : 'COLLECT_FAILED' }));
      else resolve(stdout);
    });
  });
}

export async function prepareNative() {
  if (process.platform === 'win32') return { ready: true, platform: 'win32' };
  if (process.platform !== 'darwin') return { ready: false, error: '仅支持 macOS 与 Windows 本地采集' };
  if (!nativePromise) nativePromise = (async () => {
    const source = join(here, 'native-probe.swift');
    const digest = createHash('sha256').update(await readFile(source)).digest('hex').slice(0, 16);
    const cache = join(tmpdir(), `ip-environment-check-${process.getuid()}`);
    await mkdir(cache, { recursive: true, mode: 0o700 });
    await chmod(cache, 0o700);
    const executable = join(cache, `native-${process.arch}-${digest}`);
    try { await access(executable, constants.X_OK); }
    catch {
      await execute('/usr/bin/xcrun', ['swiftc', '-swift-version', '5', '-O', source, '-o', executable], { timeout: 60_000 });
      await chmod(executable, 0o700);
    }
    return { ready: true, executable };
  })().catch(() => ({ ready: false, error: '系统采集组件暂不可用' }));
  return nativePromise;
}

export function isPublicIPv4(ip) {
  if (isIP(ip) !== 4) return false;
  const [a, b, c] = ip.split('.').map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
    || (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && [0, 2].includes(c))
    || (a === 192 && b === 88 && c === 99) || (a === 198 && (b === 18 || b === 19))
    || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113));
}

export function isPublicIP(ip) {
  if (isIP(ip) === 4) return isPublicIPv4(ip);
  if (isIP(ip) !== 6 || ip.includes('%')) return false;
  // Only global-unicast IPv6. ULA, link-local, loopback, multicast, mapped IPv4,
  // documentation and special-use ranges must never be sent to an IP database.
  const first = parseInt(ip.split(':')[0] || '0', 16);
  if (first < 0x2000 || first > 0x3fff) return false;
  const second = parseInt(ip.split(':')[1] || '0', 16);
  if (first === 0x2001 && (second === 0xdb8 || second <= 0x1ff)) return false;
  if (first === 0x3fff && second <= 0x0fff) return false;
  return true;
}

export function sanitizeProxy(raw, { pac = false } = {}) {
  if (!raw || typeof raw !== 'string') return '未设置';
  if (!raw.includes('://') && !/^([^\s/@?#]+):\d+$/.test(raw)) return '已配置（详情隐藏）';
  try {
    const url = new URL(raw.includes('://') ? raw : `http://${raw}`);
    if (!['http:', 'https:', 'socks:', 'socks4:', 'socks4a:', 'socks5:', 'socks5h:'].includes(url.protocol)) return '已配置（详情隐藏）';
    if (!url.hostname) return '已配置（详情隐藏）';
    // Paths and query strings can also carry credentials, especially PAC URLs.
    return `${url.protocol}//${url.host}${pac ? '/…' : ''}${url.username || url.password || url.search ? '（凭据已隐藏）' : ''}`;
  } catch { return '已配置（详情隐藏）'; }
}

export function parseProxy(text = '') {
  const root = {};
  let depth = 0, exceptionStart = -1;
  const lines = text.split('\n');
  lines.forEach((line, index) => {
    if (depth === 1) {
      const entry = line.match(/^\s*(\w+)\s*:\s*(.+)$/);
      if (entry) {
        root[entry[1]] = entry[2].trim();
        if (entry[1] === 'ExceptionsList') exceptionStart = index;
      }
    }
    depth += (line.match(/\{/g) || []).length - (line.match(/\}/g) || []).length;
  });
  const value = key => root[key];
  const enabled = name => value(`${name}Enable`) === '1';
  const endpoint = name => {
    if (!enabled(name)) return '未配置';
    const host = value(`${name}Proxy`), port = value(`${name}Port`);
    if (!host || !/^\d+$/.test(port || '')) return '已开启（地址缺测）';
    return sanitizeProxy(`${name === 'SOCKS' ? 'socks5' : 'http'}://${host}:${port}`).replace(/^\w+:\/\//, '');
  };
  const exceptionBlock = exceptionStart >= 0 ? lines.slice(exceptionStart + 1).join('\n').split('}')[0] : '';
  const exceptions = [...(exceptionBlock || '').matchAll(/^\s*\d+\s*:\s*(.+)$/gm)].map(match => match[1].trim()).filter(item => /^[\w.*<>:/,\-]+$/.test(item));
  return [
    ['HTTP 代理', endpoint('HTTP'), enabled('HTTP') ? 'mono' : 'muted'],
    ['HTTPS 代理', endpoint('HTTPS'), enabled('HTTPS') ? 'mono' : 'muted'],
    ['SOCKS 代理', endpoint('SOCKS'), enabled('SOCKS') ? 'mono' : 'muted'],
    ['自动代理 PAC', enabled('ProxyAutoConfig') ? sanitizeProxy(value('ProxyAutoConfigURLString'), { pac: true }) : '未配置', enabled('ProxyAutoConfig') ? '' : 'muted'],
    ['自动代理发现', enabled('ProxyAutoDiscovery') ? '已开启' : '已关闭'],
    ['代理绕过', exceptions.join(', ') || '未配置', exceptions.length ? 'mono' : 'muted'],
  ];
}

export function parseResolvers(text = '') {
  return [...new Set([...text.matchAll(/nameserver\[\d+\]\s*:\s*(\S+)/g)].map(match => match[1]))]
    .filter(ip => isIP(ip.split('%')[0])).map(ip => ({ ip, name: '系统配置' }));
}

export function parseInterfaces(text = '') {
  return text.split(/(?=^[a-z][\w.]*:\s+flags=)/m).flatMap(block => {
    const name = block.match(/^([\w.]+):\s+flags=/)?.[1];
    if (!name) return [];
    return [{ name, active: /status:\s+active/.test(block), up: /<[^>]*\bUP\b/.test(block), ipv4: [...block.matchAll(/^\s+inet\s+(\S+)/gm)].map(match => match[1]), ipv6: [...block.matchAll(/^\s+inet6\s+(\S+)/gm)].map(match => match[1]) }];
  });
}

export function proxyEnvironment(env = process.env) {
  const keys = ['http_proxy', 'HTTP_PROXY', 'https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY', 'no_proxy', 'NO_PROXY'];
  return keys.map(key => {
    const raw = env[key];
    const label = key === 'HTTP_PROXY' ? 'HTTP_PROXY（curl 不采用）' : key;
    if (!raw) return [label, '未设置', 'muted'];
    if (key.toLowerCase() === 'no_proxy') {
      const entries = raw.split(',').map(part => part.trim()).filter(part => /^[\w.*:[\]/-]+$/.test(part));
      return [key, entries.length ? entries.join(', ') : '已配置（详情隐藏）', 'mono'];
    }
    return [label, sanitizeProxy(raw), 'mono'];
  });
}

async function curlJSON(url, { signal, timeout = 12 } = {}) {
  const response = await execute(CURL_BIN, ['--disable', '--fail', '--silent', '--show-error', '--max-time', String(timeout), '--connect-timeout', '5', '--proto', '=https', '--max-redirs', '0', '--header', 'Cache-Control: no-cache', url], { signal, timeout: (timeout + 1) * 1000 });
  return JSON.parse(response);
}

/** Parse Windows HKCU Internet Settings proxy values safely without leaking credentials. */
export function parseWindowsProxy(settings = {}) {
  const enabled = Number(settings.proxyEnable) === 1;
  const rawServer = typeof settings.proxyServer === 'string' ? settings.proxyServer.trim() : '';
  const endpoints = { http: '未配置', https: '未配置', socks: '未配置' };
  const active = { http: false, https: false, socks: false };
  if (enabled && rawServer) {
    if (rawServer.includes('=')) {
      for (const part of rawServer.split(';')) {
        const [protoRaw, valueRaw] = part.split('=').map(s => s.trim());
        const proto = (protoRaw || '').toLowerCase();
        if (!valueRaw) continue;
        const clean = sanitizeProxy(valueRaw).replace(/^\w+:\/\//, '');
        if (proto === 'http') { endpoints.http = clean; active.http = true; }
        else if (proto === 'https') { endpoints.https = clean; active.https = true; }
        else if (proto === 'socks' || proto === 'socks5') { endpoints.socks = clean; active.socks = true; }
      }
    } else {
      const clean = sanitizeProxy(rawServer).replace(/^\w+:\/\//, '');
      endpoints.http = clean; endpoints.https = clean;
      active.http = true; active.https = true;
    }
  }
  const pacRaw = typeof settings.autoConfigUrl === 'string' ? settings.autoConfigUrl.trim() : '';
  const bypassRaw = typeof settings.proxyOverride === 'string' ? settings.proxyOverride.trim() : '';
  const bypass = bypassRaw
    ? bypassRaw.split(/[;,]/).map(s => s.trim()).filter(item => /^[\w.*<>:/,\-]+$/.test(item))
    : [];
  return [
    ['HTTP 代理', endpoints.http, active.http ? 'mono' : 'muted'],
    ['HTTPS 代理', endpoints.https, active.https ? 'mono' : 'muted'],
    ['SOCKS 代理', endpoints.socks, active.socks ? 'mono' : 'muted'],
    ['自动代理 PAC', pacRaw ? sanitizeProxy(pacRaw, { pac: true }) : '未配置', pacRaw ? '' : 'muted'],
    ['自动代理发现', settings.autoDetect === true ? '已开启' : '已关闭'],
    ['代理绕过', bypass.length ? bypass.join(', ') : '未配置', bypass.length ? 'mono' : 'muted'],
  ];
}

const WINDOWS_COLLECT_SCRIPT = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$reg = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$culture = [System.Globalization.CultureInfo]::CurrentUICulture
$region = [System.Globalization.RegionInfo]::CurrentRegion
$dns = @(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { @{ name = $_.Name; desc = $_.InterfaceDescription; virtual = [bool]$_.Virtual } })
$v4Route = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1).InterfaceAlias
$v6Route = (Get-NetRoute -DestinationPrefix '::/0' | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1).InterfaceAlias
$ipv6Addrs = @(Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.AddressState -eq 'Preferred' } | ForEach-Object { $_.IPAddress })
function Probe-Url($url, $timeoutSec) {
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $res = Invoke-RestMethod -Uri ($url + '&nonce=' + [guid]::NewGuid().ToString()) -TimeoutSec $timeoutSec -Headers @{ 'Cache-Control' = 'no-cache' }
    $sw.Stop()
    return @{ status = 'complete'; ip = [string]$res.ip; durationMs = [int]$sw.ElapsedMilliseconds }
  } catch {
    $sw.Stop()
    $msg = $_.Exception.Message
    $reason = if ($msg -match 'timed out|timeout') { 'timeout' } elseif ($msg -match 'resolve|name') { 'dns_failed' } elseif ($msg -match 'SSL|TLS|secure') { 'tls_failed' } else { 'connect_failed' }
    return @{ status = 'failed'; reason = $reason; durationMs = [int]$sw.ElapsedMilliseconds }
  }
}
$v4Probe = Probe-Url 'https://api.ipify.org?format=json' 12
$v6Probe = Probe-Url 'https://api6.ipify.org?format=json' 6
$out = @{
  device = @{
    locale = $culture.Name
    regionCode = $region.TwoLetterISORegionName
    language = $culture.DisplayName
  }
  proxy = @{
    proxyEnable = $reg.ProxyEnable
    proxyServer = $reg.ProxyServer
    proxyOverride = $reg.ProxyOverride
    autoConfigUrl = $reg.AutoConfigURL
    autoDetect = ($reg.AutoDetect -eq 1)
  }
  dns = $dns
  adapters = $adapters
  v4Route = $v4Route
  v6Route = $v6Route
  ipv6Addrs = $ipv6Addrs
  v4Probe = $v4Probe
  v6Probe = $v6Probe
}
$out | ConvertTo-Json -Depth 6 -Compress
`;

async function collectWindows({ signal } = {}) {
  const date = new Date().toISOString();
  const errors = [];
  const [psOut, terminal, nativeStun] = await Promise.all([
    execute('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', WINDOWS_COLLECT_SCRIPT], { signal, timeout: 22_000 }).catch(() => ''),
    terminalProbe(signal),
    probeStunUDP({ signal, timeoutMs: 3500 }),
  ]);
  let ps = {};
  try { ps = JSON.parse(psOut); } catch { errors.push({ item: 'Windows 环境', message: signal?.aborted ? '已取消' : '未能读取系统信息' }); }
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  const offsetMin = -new Date().getTimezoneOffset();
  const utcOffset = `UTC${offsetMin >= 0 ? '+' : '-'}${String(Math.floor(Math.abs(offsetMin) / 60)).padStart(2, '0')}:${String(Math.abs(offsetMin) % 60).padStart(2, '0')}`;
  const regionCode = typeof ps.device?.regionCode === 'string' ? ps.device.regionCode.toUpperCase() : '';
  let regionLabel = regionCode;
  if (/^[A-Z]{2}$/.test(regionCode)) {
    try { regionLabel = regionNames.of(regionCode); } catch { /* keep code */ }
  }
  const device = {
    locale: ps.device?.locale || '',
    regionCode,
    region: regionLabel,
    timeZone: tz,
    utcOffset,
    language: ps.device?.language || '',
    languages: ps.device?.locale ? [ps.device.locale] : [],
  };
  const mac = ps.v4Probe?.status === 'complete' && isPublicIPv4(ps.v4Probe.ip)
    ? { id: 'mac', name: '系统请求', status: 'complete', ip: ps.v4Probe.ip, target: PROBE_TARGET, addressFamily: 'IPv4', date, durationMs: ps.v4Probe.durationMs }
    : { id: 'mac', name: '系统请求', status: 'failed', ip: null, target: PROBE_TARGET, addressFamily: 'IPv4', date, error: '系统请求失败或超时' };
  const nativeIPv6Probe = ps.v6Probe?.status === 'complete' && isPublicIP(ps.v6Probe.ip)
    ? { status: 'complete', ip: ps.v6Probe.ip, durationMs: ps.v6Probe.durationMs }
    : ps.v6Probe ? { status: 'failed', reason: ps.v6Probe.reason || 'network_error', durationMs: ps.v6Probe.durationMs } : null;
  const adapters = Array.isArray(ps.adapters) ? ps.adapters : [];
  const tunnels = adapters.filter(a => /tun|tap|wireguard|clash|wintun|vpn/i.test(`${a.name || ''} ${a.desc || ''}`));
  const physical = adapters.filter(a => !tunnels.includes(a) && !a.virtual);
  const proxyRows = ps.proxy ? parseWindowsProxy(ps.proxy) : ['HTTP 代理', 'HTTPS 代理', 'SOCKS 代理', '自动代理 PAC', '自动代理发现', '代理绕过'].map(label => [label, '未能读取', 'muted']);
  const connection = [
    ['网络接入', physical.map(a => a.desc || a.name).filter(Boolean).join(' / ') || '未取得样本', physical.length ? '' : 'muted'],
    ['物理接口', physical.map(a => a.name).filter(Boolean).join(', ') || '未取得样本', physical.length ? 'mono' : 'muted'],
    ['隧道接口', tunnels.map(a => a.name).filter(Boolean).join(', ') || (adapters.length ? '未观察到' : '未能读取'), tunnels.length ? 'mono' : 'muted'],
    ['IPv4 默认路由', ps.v4Route || '未取得样本', ps.v4Route ? 'mono' : 'muted'],
    ...proxyRows,
  ];
  const dnsResolvers = [...new Set((Array.isArray(ps.dns) ? ps.dns : []).filter(ip => typeof ip === 'string' && isIP(ip.split('%')[0])))]
    .map(ip => ({ ip, name: '系统配置' }));
  const localHTTPSProxy = connection.find(row => row[0] === 'HTTPS 代理')?.[1]?.match(/^(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)$/);
  const proxyChain = await collectProxyChain({ signal, expectedPort: localHTTPSProxy ? Number(localHTTPSProxy[1]) : undefined });
  const hasPublicIPv6Address = Array.isArray(ps.ipv6Addrs) && ps.ipv6Addrs.some(addr => isPublicIP(String(addr).split('%')[0]));
  const diagnostics = {
    ipv6: {
      hasPublicAddress: Array.isArray(ps.ipv6Addrs) ? hasPublicIPv6Address : null,
      defaultRoute: ps.v6Route || null,
      proxyConfigured: Boolean(localHTTPSProxy),
      proxyIPv6Enabled: proxyChain?.capabilities?.ipv6 ?? null,
      nativeProbe: nativeIPv6Probe,
    },
    webrtc: {
      proxyUdpEnabled: proxyChain?.capabilities?.udp ?? null,
      udpDisabledNodes: proxyChain?.capabilities?.udpDisabledNodes || [],
      proxyTunEnabled: proxyChain?.capabilities?.tun ?? null,
      nativeStun,
    },
  };
  return {
    id: randomUUID(), date, device, sources: [mac, terminal], connection, terminalProxy: proxyEnvironment(),
    proxyChain, diagnostics, dnsResolvers,
    dnsStatus: dnsResolvers.length ? 'configured' : 'unavailable',
    dnsSummary: dnsResolvers.length ? `已读取 ${dnsResolvers.length} 个系统 DNS 地址` : '系统 DNS 未能读取',
    errors,
  };
}

async function terminalProbe(signal) {
  const date = new Date().toISOString(), start = performance.now();
  const source = { id: 'terminal', name: '检测进程', status: 'failed', ip: null, target: PROBE_TARGET, addressFamily: 'IPv4', date };
  try {
    const data = await curlJSON(`${PROBE_TARGET}&nonce=${randomUUID()}`, { signal });
    if (!isPublicIPv4(data.ip)) throw new Error('Invalid IP');
    return { ...source, status: 'complete', ip: data.ip, durationMs: Math.round(performance.now() - start) };
  } catch { return { ...source, durationMs: Math.round(performance.now() - start), error: signal?.aborted ? '已取消' : '探针请求失败或超时' }; }
}

const STUN_HOST = 'stun.cloudflare.com';
const STUN_PORT = 3478;
const STUN_MAGIC_COOKIE = 0x2112a442;

/** Parse an RFC 5389 STUN Binding Success Response and verify transaction ID. */
export function parseStunBindingResponse(buffer, transactionId) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 20) return null;
  if (buffer.readUInt16BE(0) !== 0x0101) return null;
  if (buffer.readUInt32BE(4) !== STUN_MAGIC_COOKIE) return null;
  if (!buffer.subarray(8, 20).equals(transactionId)) return null;
  const msgLength = Math.min(buffer.readUInt16BE(2), buffer.length - 20);
  let offset = 20;
  const end = 20 + msgLength;
  while (offset + 4 <= end) {
    const type = buffer.readUInt16BE(offset);
    const length = buffer.readUInt16BE(offset + 2);
    const valueStart = offset + 4;
    if (valueStart + length > end) break;
    // XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001)
    if ((type === 0x0020 || type === 0x0001) && length >= 8) {
      const family = buffer[valueStart + 1];
      if (family === 0x01 && length >= 8) {
        const cookie = buffer.subarray(4, 8);
        const octets = [...buffer.subarray(valueStart + 4, valueStart + 8)]
          .map((byte, index) => (type === 0x0020 ? byte ^ cookie[index] : byte));
        const ip = octets.join('.');
        if (isPublicIPv4(ip)) return { addressFamily: 'IPv4', hasPublicAddress: true };
      } else if (family === 0x02 && length >= 20) {
        const mask = buffer.subarray(4, 20);
        const bytes = [...buffer.subarray(valueStart + 4, valueStart + 20)]
          .map((byte, index) => (type === 0x0020 ? byte ^ mask[index] : byte));
        const groups = [];
        for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
        if (isPublicIP(groups.join(':'))) return { addressFamily: 'IPv6', hasPublicAddress: true };
      }
    }
    offset = valueStart + length + ((4 - (length % 4)) % 4);
  }
  return { hasPublicAddress: false };
}

/** Read-only RFC 5389 UDP STUN reachability check to distinguish UDP blocking vs browser blocking. */
export async function probeStunUDP({ signal, timeoutMs = 3500 } = {}) {
  const started = performance.now();
  if (signal?.aborted) return { status: 'cancelled', durationMs: 0 };
  let resolved;
  try {
    resolved = await lookup(STUN_HOST, { family: 4 });
  } catch {
    return { status: signal?.aborted ? 'cancelled' : 'dns_failed', durationMs: Math.round(performance.now() - started) };
  }
  if (signal?.aborted) return { status: 'cancelled', durationMs: Math.round(performance.now() - started) };
  return new Promise(resolve => {
    const socket = createSocket('udp4');
    const txId = randomBytes(12);
    const packet = Buffer.alloc(20);
    packet.writeUInt16BE(0x0001, 0); // Binding Request
    packet.writeUInt16BE(0, 2);
    packet.writeUInt32BE(STUN_MAGIC_COOKIE, 4);
    txId.copy(packet, 8);
    let settled = false;
    const done = result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      try { socket.close(); } catch { /* already closed */ }
      resolve({ ...result, durationMs: Math.round(performance.now() - started) });
    };
    const onAbort = () => done({ status: 'cancelled' });
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => done({ status: 'timeout' }), timeoutMs);
    socket.on('message', msg => {
      const parsed = parseStunBindingResponse(msg, txId);
      if (parsed) done({ status: 'complete', ...parsed });
    });
    socket.on('error', () => done({ status: 'network_error' }));
    socket.send(packet, STUN_PORT, resolved.address, error => {
      if (error) done({ status: 'network_error' });
    });
  });
}

export async function collectLocal({ signal } = {}) {
  if (isWindows) return collectWindows({ signal });
  const date = new Date().toISOString(), native = await prepareNative();
  const errors = [];
  const read = async (label, file, args) => {
    try { return await execute(file, args, { signal, timeout: 6000 }); }
    catch { errors.push({ item: label, message: signal?.aborted ? '已取消' : '未能读取' }); return ''; }
  };
  const results = await Promise.all([
    native.ready ? read('Mac 环境', native.executable, ['--device']) : '',
    native.ready ? execute(native.executable, ['--probe'], { signal, timeout: 17_000 }).catch(() => '') : '',
    native.ready ? execute(native.executable, ['--probe-ipv6'], { signal, timeout: 10_000 }).catch(() => '') : '',
    terminalProbe(signal),
    read('系统代理', '/usr/sbin/scutil', ['--proxy']),
    read('系统 DNS', '/usr/sbin/scutil', ['--dns']),
    read('网络接口', '/sbin/ifconfig', []),
    read('默认路由', '/sbin/route', ['-n', 'get', 'default']),
    execute('/sbin/route', ['-n', 'get', '-inet6', 'default'], { signal, timeout: 3000 }).catch(() => ''),
    read('硬件接口', '/usr/sbin/networksetup', ['-listallhardwareports']),
    probeStunUDP({ signal, timeoutMs: 3500 }),
  ]);
  const [deviceJSON, macJSON, macIPv6JSON, terminal, proxy, dns, interfacesText, route, route6, ports, nativeStun] = results;
  let device = {}, mac = { id: 'mac', name: 'Mac 系统请求', status: 'failed', ip: null, target: PROBE_TARGET, addressFamily: 'IPv4', date, error: native.error || '系统请求失败或超时' };
  let nativeIPv6Probe = null;
  try { device = JSON.parse(deviceJSON); } catch { errors.push({ item: 'Mac 环境', message: native.error || '未能读取' }); }
  try { const parsed = JSON.parse(macJSON); if (parsed.status === 'complete' && isPublicIPv4(parsed.ip)) mac = parsed; } catch { /* keep failure */ }
  try {
    const parsed = JSON.parse(macIPv6JSON);
    nativeIPv6Probe = parsed.status === 'complete' && isPublicIP(parsed.ip)
      ? { status: 'complete', ip: parsed.ip, durationMs: parsed.durationMs }
      : { status: 'failed', reason: parsed.reason || 'network_error', httpStatus: parsed.httpStatus, durationMs: parsed.durationMs };
  } catch { /* unavailable */ }
  const interfaces = parseInterfaces(interfacesText);
  const physical = interfaces.filter(item => /^en\d+$/.test(item.name) && item.active);
  const tunnels = interfaces.filter(item => /^utun\d+$/.test(item.name) && item.up);
  const hasPublicIPv6Address = [...physical, ...tunnels].some(item => item.ipv6.some(addr => isPublicIP(addr.split('%')[0])));
  const ipv6DefaultRoute = route6.match(/^\s*interface:\s*(\S+)/m)?.[1] || null;
  const hardware = [...ports.matchAll(/Hardware Port:\s*([^\n]+)\nDevice:\s*(\S+)/g)];
  const hardwareNames = physical.map(item => hardware.find(port => port[2] === item.name)?.[1]).filter(Boolean);
  const routeInterface = route.match(/^\s*interface:\s*(\S+)/m)?.[1];
  const connection = [
    ['网络接入', hardwareNames.join(' / ') || '未取得样本', hardwareNames.length ? '' : 'muted'],
    ['物理接口', physical.map(item => item.name).join(', ') || '未取得样本', physical.length ? 'mono' : 'muted'],
    ['隧道接口', tunnels.map(item => item.name).join(', ') || (interfacesText ? '未观察到' : '未能读取'), tunnels.length ? 'mono' : 'muted'],
    ['IPv4 默认路由', routeInterface || '未取得样本', routeInterface ? 'mono' : 'muted'],
    ...(proxy ? parseProxy(proxy) : ['HTTP 代理', 'HTTPS 代理', 'SOCKS 代理', '自动代理 PAC', '自动代理发现', '代理绕过'].map(label => [label, '未能读取', 'muted'])),
  ];
  const dnsResolvers = parseResolvers(dns);
  const localHTTPSProxy = connection.find(row => row[0] === 'HTTPS 代理')?.[1]?.match(/^(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)$/);
  const proxyChain = await collectProxyChain({ signal, expectedPort: localHTTPSProxy ? Number(localHTTPSProxy[1]) : undefined });
  const diagnostics = {
    ipv6: {
      hasPublicAddress: interfacesText ? hasPublicIPv6Address : null,
      defaultRoute: ipv6DefaultRoute,
      proxyConfigured: Boolean(localHTTPSProxy),
      proxyIPv6Enabled: proxyChain?.capabilities?.ipv6 ?? null,
      nativeProbe: nativeIPv6Probe,
    },
    webrtc: {
      proxyUdpEnabled: proxyChain?.capabilities?.udp ?? null,
      udpDisabledNodes: proxyChain?.capabilities?.udpDisabledNodes || [],
      proxyTunEnabled: proxyChain?.capabilities?.tun ?? null,
      nativeStun,
    },
  };
  return { id: randomUUID(), date, device, sources: [mac, terminal], connection, terminalProxy: proxyEnvironment(), proxyChain, diagnostics, dnsResolvers, dnsStatus: dnsResolvers.length ? 'configured' : 'unavailable', dnsSummary: dnsResolvers.length ? `已读取 ${dnsResolvers.length} 个系统 DNS 地址` : '系统 DNS 未能读取', errors };
}

const regionNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' });

const PROXYCHECK_TYPES = {
  Residential: '住宅 / 家宽',
  Hosting: '机房 / 数据中心',
  DCH: '机房 / 数据中心',
  Business: '商业宽带',
  Wireless: '移动网络',
  Mobile: '移动网络',
  VPN: 'VPN / 代理',
  'Compromised Server': '受控服务器',
  TOR: 'Tor 出口',
};

export function parseGeoProvider(provider, ip, data) {
  if (!data || typeof data !== 'object') return null;
  const countryName = code => {
    try { return regionNames.of(code); } catch { return code; }
  };
  if (provider === 'proxycheck.io') {
    const entry = data[ip];
    if (data.status !== 'ok' || !entry || typeof entry !== 'object') return null;
    const cc = /^[A-Z]{2}$/.test(entry.isocode || '') ? entry.isocode : '';
    const country = cc ? countryName(cc) : '';
    const city = String(entry.city || '');
    const rawAsn = typeof entry.asn === 'string' ? entry.asn.trim() : '';
    const asn = /^AS\d+$/.test(rawAsn) ? rawAsn : null;
    const org = typeof entry.provider === 'string' && entry.provider ? entry.provider
      : (typeof entry.organisation === 'string' && entry.organisation ? entry.organisation : null);
    const proxyFlag = entry.proxy === 'yes' ? true : entry.proxy === 'no' ? false : null;
    const rawType = typeof entry.type === 'string' ? entry.type.trim() : '';
    const mappedType = PROXYCHECK_TYPES[rawType] || null;
    const riskScore = Number.isInteger(entry.risk) && entry.risk >= 0 && entry.risk <= 100 ? entry.risk : null;
    const subnetDevices = Number.isInteger(entry.devices?.subnet) && entry.devices.subnet >= 0 ? entry.devices.subnet : null;
    return {
      source: 'proxycheck.io', sourceUrl: 'https://proxycheck.io/api/',
      countryCode: cc, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof entry.timezone === 'string' && entry.timezone ? entry.timezone : null,
      asn, org, organization: org, isp: org,
      networkType: mappedType,
      rawNetworkType: rawType || null,
      puritySignals: {
        source: 'proxycheck.io',
        score: riskScore,
        isProxy: proxyFlag,
        isVpn: rawType === 'VPN' ? true : (proxyFlag === false ? false : null),
        isTor: rawType === 'TOR' ? true : (proxyFlag === false ? false : null),
        isDatacenter: rawType === 'Hosting' || rawType === 'DCH' ? true : (rawType === 'Residential' || rawType === 'Wireless' ? false : null),
        isMobile: rawType === 'Wireless' || rawType === 'Mobile' ? true : null,
        subnetDevices,
      },
    };
  }
  if (data.ip !== ip) return null;
  if (provider === 'ipquery.io') {
    const loc = data.location;
    const ispInfo = data.isp;
    if (!loc || !/^[A-Z]{2}$/.test(loc.country_code || '')) return null;
    const country = countryName(loc.country_code);
    const city = String(loc.city || '');
    const rawAsn = typeof ispInfo?.asn === 'string' ? ispInfo.asn.trim() : '';
    const asn = /^AS\d+$/.test(rawAsn) ? rawAsn : (/^\d+$/.test(rawAsn) ? `AS${rawAsn}` : null);
    const org = typeof ispInfo?.org === 'string' && ispInfo.org ? ispInfo.org
      : (typeof ispInfo?.isp === 'string' && ispInfo.isp ? ispInfo.isp : null);
    const r = data.risk && typeof data.risk === 'object' ? data.risk : null;
    const isDatacenter = typeof r?.is_datacenter === 'boolean' ? r.is_datacenter : null;
    const isMobile = typeof r?.is_mobile === 'boolean' ? r.is_mobile : null;
    const isVpn = typeof r?.is_vpn === 'boolean' ? r.is_vpn : null;
    const isProxy = typeof r?.is_proxy === 'boolean' ? r.is_proxy : null;
    const isTor = typeof r?.is_tor === 'boolean' ? r.is_tor : null;
    const riskScore = Number.isInteger(r?.risk_score) && r.risk_score >= 0 && r.risk_score <= 100 ? r.risk_score : null;
    const networkType = isDatacenter === true ? '机房 / 数据中心'
      : isMobile === true ? '移动网络'
        : (isDatacenter === false && isMobile === false ? '非机房（疑似宽带）' : null);
    return {
      source: 'ipquery.io', sourceUrl: 'https://ipquery.io/',
      countryCode: loc.country_code, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof loc.timezone === 'string' && loc.timezone ? loc.timezone : null,
      asn, org, organization: org,
      isp: typeof ispInfo?.isp === 'string' && ispInfo.isp ? ispInfo.isp : org,
      networkType,
      puritySignals: r ? {
        source: 'ipquery.io',
        score: riskScore,
        isProxy, isVpn, isTor, isDatacenter, isMobile,
        subnetDevices: null,
      } : null,
    };
  }
  if (provider === 'ipwho.is') {
    if (data.success !== true || !/^[A-Z]{2}$/.test(data.country_code || '')) return null;
    const country = countryName(data.country_code);
    const city = String(data.city || '');
    return {
      source: 'ipwho.is', sourceUrl: 'https://ipwhois.io/documentation',
      countryCode: data.country_code, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof data.timezone?.id === 'string' ? data.timezone.id : null,
      asn: Number.isInteger(data.connection?.asn) ? `AS${data.connection.asn}` : null,
      org: typeof data.connection?.org === 'string' ? data.connection.org : null,
      organization: typeof data.connection?.org === 'string' ? data.connection.org : null,
      isp: typeof data.connection?.isp === 'string' ? data.connection.isp : null,
      networkType: null,
    };
  }
  if (provider === 'ipinfo.io') {
    if (!/^[A-Z]{2}$/.test(data.country || '')) return null;
    const country = countryName(data.country);
    const city = String(data.city || '');
    const rawOrg = typeof data.org === 'string' ? data.org.trim() : '';
    const orgMatch = rawOrg.match(/^(AS\d+)\s*(.*)$/);
    const asn = orgMatch ? orgMatch[1] : null;
    const org = orgMatch ? (orgMatch[2].trim() || rawOrg) : (rawOrg || null);
    return {
      source: 'ipinfo.io', sourceUrl: 'https://ipinfo.io/developers',
      countryCode: data.country, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof data.timezone === 'string' && data.timezone ? data.timezone : null,
      asn, org, organization: org, isp: org, networkType: null,
    };
  }
  if (provider === 'geojs.io') {
    if (!/^[A-Z]{2}$/.test(data.country_code || '')) return null;
    const country = countryName(data.country_code);
    const city = String(data.city || '');
    const org = typeof data.organization_name === 'string' && data.organization_name
      ? data.organization_name
      : (typeof data.organization === 'string' && data.organization ? data.organization.replace(/^AS\d+\s*/, '') : null);
    return {
      source: 'geojs.io', sourceUrl: 'https://www.geojs.io/',
      countryCode: data.country_code, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof data.timezone === 'string' && data.timezone ? data.timezone : null,
      asn: Number.isInteger(data.asn) ? `AS${data.asn}` : null,
      org, organization: org, isp: org, networkType: null,
    };
  }
  if (provider === 'ip.sb') {
    if (!/^[A-Z]{2}$/.test(data.country_code || '')) return null;
    const country = countryName(data.country_code);
    const city = String(data.city || '');
    const org = typeof data.asn_organization === 'string' && data.asn_organization
      ? data.asn_organization
      : (typeof data.organization === 'string' && data.organization ? data.organization : null);
    return {
      source: 'ip.sb', sourceUrl: 'https://ip.sb/api/',
      countryCode: data.country_code, country, city,
      location: [country, city].filter(Boolean).join(' · '),
      timeZone: typeof data.timezone === 'string' && data.timezone ? data.timezone : null,
      asn: Number.isInteger(data.asn) ? `AS${data.asn}` : null,
      org, organization: org,
      isp: typeof data.isp === 'string' && data.isp ? data.isp : org,
      networkType: null,
    };
  }
  return null;
}

export function mergeGeoResults(valid) {
  const geoValid = valid.filter(r => /^[A-Z]{2}$/.test(r.countryCode || ''));
  const best = geoValid.find(r => r.timeZone && r.asn) || geoValid.find(r => r.timeZone) || geoValid[0];
  if (!best) return null;

  const countries = [...new Set(geoValid.map(r => r.countryCode))];
  const geoConsensus = {
    sourceCount: geoValid.length,
    countries,
    consistent: countries.length === 1,
    sources: geoValid.map(r => ({ name: r.source, countryCode: r.countryCode, city: r.city || '' })),
  };

  const proxyCheck = valid.find(r => r.source === 'proxycheck.io');
  const ipQuery = valid.find(r => r.source === 'ipquery.io');
  const signals = [proxyCheck?.puritySignals, ipQuery?.puritySignals].filter(Boolean);

  // Explicit network type: prefer proxycheck.io explicit Residential/Hosting/Business, else ipquery.io datacenter/mobile.
  let networkType = proxyCheck?.networkType || ipQuery?.networkType || null;
  let networkTypeSource = proxyCheck?.networkType ? 'proxycheck.io' : (ipQuery?.networkType ? 'ipquery.io' : null);
  if (proxyCheck?.networkType === '商业宽带' && ipQuery?.puritySignals?.isDatacenter === true) {
    networkType = '机房 / 商宽';
    networkTypeSource = 'proxycheck.io + ipquery.io';
  }

  const combineBool = key => {
    const vals = signals.map(s => s[key]).filter(v => typeof v === 'boolean');
    if (!vals.length) return null;
    return vals.some(Boolean);
  };
  const isVpn = combineBool('isVpn');
  const isProxy = combineBool('isProxy');
  const isTor = combineBool('isTor');
  const isDatacenter = combineBool('isDatacenter');
  const isMobile = combineBool('isMobile');

  const scores = signals.filter(s => Number.isInteger(s.score)).map(s => ({ name: s.source, score: s.score }));
  const purity = signals.length ? {
    score: scores.length ? Math.max(...scores.map(s => s.score)) : null,
    sources: scores,
    isDatacenter, isMobile, isVpn, isProxy, isTor,
    subnetDevices: proxyCheck?.puritySignals?.subnetDevices ?? null,
  } : null;

  const privacy = typeof isVpn === 'boolean' && typeof isProxy === 'boolean' && typeof isTor === 'boolean'
    ? { status: 'complete', vpn: isVpn, proxy: isProxy, tor: isTor, source: signals.map(s => s.source).join(' + ') }
    : null;

  return {
    ...best,
    networkType,
    networkTypeSource,
    geoConsensus,
    purity,
    privacy,
  };
}

export async function collectIntelligence(ips, { signal } = {}) {
  const providers = [
    { name: 'ipquery.io', url: ip => `https://api.ipquery.io/${encodeURIComponent(ip)}` },
    { name: 'ipwho.is', url: ip => `https://ipwho.is/${encodeURIComponent(ip)}` },
    { name: 'ipinfo.io', url: ip => `https://ipinfo.io/${encodeURIComponent(ip)}/json` },
    { name: 'geojs.io', url: ip => `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json` },
    { name: 'ip.sb', url: ip => `https://api.ip.sb/geoip/${encodeURIComponent(ip)}` },
    { name: 'proxycheck.io', url: ip => `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1` },
  ];
  const records = await Promise.all(ips.map(async ip => {
    const base = { ip, status: 'failed', source: 'ipquery.io', sourceUrl: 'https://ipquery.io/', date: new Date().toISOString() };
    const results = await Promise.all(providers.map(async provider => {
      if (signal?.aborted) return null;
      try {
        const data = await curlJSON(provider.url(ip), { signal, timeout: 6 });
        return parseGeoProvider(provider.name, ip, data);
      } catch { return null; }
    }));
    const merged = mergeGeoResults(results.filter(Boolean));
    if (merged) return { ...base, ...merged, status: 'complete', date: new Date().toISOString() };
    return { ...base, error: signal?.aborted ? '已取消' : '全部归属源查询失败或超时' };
  }));
  return { records, errors: records.filter(record => record.status !== 'complete').map(record => ({ item: record.ip, message: record.error })) };
}
