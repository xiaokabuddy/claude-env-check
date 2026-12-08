// Keep missing observations distinct from a successful check in every UI state.
const pending = (scanning, verb = '检测') => ({ label: scanning ? `正在${verb}…` : '等待检测', detail: scanning ? `正在${verb}` : '点击右上角「开始检测」', busy: scanning });

export function deviceDisplay(value, report, scanning = false) {
  if (report.status === 'idle') return pending(scanning, '读取').label;
  return value && !/^(未检测|未读取|未取得)$/.test(value) ? value : '未能读取';
}

export function dnsDisplay(report, scanning = false) {
  if (report.status === 'idle') return pending(scanning, '读取');
  const addresses = report.dnsResolvers?.map(resolver => resolver.ip).filter(Boolean) || [];
  if (report.dnsStatus === 'configured' && addresses.length) return {
    label: `${addresses[0]}${addresses.length > 1 ? ` +${addresses.length - 1}` : ''}`,
    detail: `系统 DNS 配置：${addresses.join('、')}`, available: true,
  };
  return { label: '未能读取 DNS', detail: '本机检测服务没有返回系统 DNS 配置' };
}

export function ipv6Display(sample, scanning = false, diagnostics = null) {
  if (!sample || sample.status === 'pending') return pending(scanning);
  if (sample.status === 'complete' && sample.ip) return { label: sample.ip, detail: sample.location || '已获取 IPv6 地址', available: true };
  const reason = sample.reason || (sample.error === '请求超时' ? 'timeout' : '');
  const diag = diagnostics && typeof diagnostics === 'object' ? diagnostics : null;
  const nativeReason = diag?.nativeProbe?.status === 'failed' ? diag.nativeProbe.reason : null;
  const noLocalIPv6 = diag?.hasPublicAddress === false && !diag?.defaultRoute;

  if (diag?.proxyIPv6Enabled === false) {
    return {
      label: '代理未开启 IPv6',
      detail: noLocalIPv6
        ? '代理核心配置中 IPv6 为关闭状态，且本机未检测到公网 IPv6 地址与默认路由'
        : '代理核心配置中 IPv6 为关闭状态，经代理发往纯 IPv6 目标的连接不会转发',
    };
  }
  if (diag?.proxyConfigured && ['connection_closed', 'connect_failed', 'tls_failed'].includes(nativeReason)) {
    return {
      label: '代理节点不支持 IPv6',
      detail: noLocalIPv6
        ? '经系统代理连接纯 IPv6 探测服务被中断，且本机无公网 IPv6 路由；通常因当前落地节点不支持 IPv6'
        : '经系统代理连接纯 IPv6 探测服务被拒绝或中断，通常因当前代理节点不支持 IPv6',
    };
  }
  if (noLocalIPv6 && (nativeReason === 'no_route' || nativeReason === 'connect_failed' || nativeReason === 'dns_failed' || !diag?.proxyConfigured)) {
    return {
      label: '本机无公网 IPv6',
      detail: '未在网卡和默认路由中发现公网 IPv6，且原生与浏览器 IPv6 探测均不可达',
    };
  }
  if (nativeReason === 'dns_failed') {
    return { label: 'IPv6 域名未解析', detail: '系统 DNS 未返回纯 IPv6 探测服务的 AAAA 地址记录' };
  }
  if (reason === 'timeout' || nativeReason === 'timeout') {
    return { label: 'IPv6 连接超时', detail: '等待 IPv6 探测服务响应超时，可能因网络或代理节点不支持 IPv6' };
  }
  if (reason === 'http_error') return { label: '检测服务响应异常', detail: `IPv6 检测服务返回 HTTP ${sample.httpStatus || '错误'}` };
  if (reason === 'invalid_response') return { label: '未返回有效 IPv6', detail: '检测服务的响应中没有有效的公网 IPv6 地址' };
  return { label: 'IPv6 检测未完成', detail: '浏览器未能取得检测结果，可能与网络或浏览器限制有关；目前无法确认 IPv6 出口' };
}

export function rtcDisplay(sample, scanning = false, diagnostics = null) {
  if (!sample || sample.status === 'pending') return pending(scanning);
  if (sample.status === 'unsupported') return { label: '浏览器不支持此检测', detail: '当前浏览器没有提供 WebRTC 检测接口' };
  const candidates = sample.status === 'complete' ? sample.candidates?.filter(item => ['srflx', 'relay'].includes(item.type) && item.address) || [] : [];
  const addresses = [...new Set(candidates.map(item => item.address))];
  if (addresses.length) return {
    label: `${addresses[0]}${addresses.length > 1 ? ` +${addresses.length - 1}` : ''}`,
    detail: `${candidates.every(item => item.type === 'relay') ? '中继 IP' : 'WebRTC 返回的公网 IP'}：${addresses.join('、')}${sample.termination === 'timeout' ? '；等待已结束，可能还有其他地址未返回' : ''}`,
    available: true,
  };
  if (sample.status === 'failed') return { label: '浏览器检测未完成', detail: '浏览器未能启动或完成 WebRTC 检测' };

  const diag = diagnostics && typeof diagnostics === 'object' ? diagnostics : null;
  const disabledNodes = Array.isArray(diag?.udpDisabledNodes) ? diag.udpDisabledNodes : [];
  const stunStatus = diag?.nativeStun?.status;

  if (diag?.proxyUdpEnabled === false) {
    return {
      label: '代理节点未开启 UDP',
      detail: `代理配置中${disabledNodes.length ? ` ${disabledNodes.join('、')} ` : '当前节点'}未启用 UDP，WebRTC 的 STUN UDP 请求无法返回公网 IP`,
    };
  }
  if (stunStatus === 'complete') {
    return {
      label: '浏览器拦截了 WebRTC 公网 IP',
      detail: `本机直连 UDP STUN 可达，但浏览器未返回公网候选${sample.mdnsHostCount > 0 ? '（仅返回 mDNS 隐藏地址）' : ''}，通常由浏览器隐私策略或扩展限制`,
    };
  }
  if (stunStatus === 'timeout' || stunStatus === 'network_error') {
    return {
      label: '网络或代理未放行 STUN UDP',
      detail: '浏览器与本机直连 UDP STUN 均未收到回复，当前代理或网络未转发 STUN UDP 流量',
    };
  }
  if (stunStatus === 'dns_failed') {
    return { label: 'STUN 域名解析失败', detail: '本机未能解析 STUN 探测服务域名，无法完成 WebRTC 公网地址检测' };
  }
  if (sample.termination === 'timeout') return { label: '等待公网 IP 超时', detail: '等待 WebRTC 返回公网 IP 超时，本次无法完成出口对照' };
  if (sample.termination === 'ice_complete' && sample.mdnsHostCount > 0) {
    return { label: '浏览器仅返回 mDNS 隐藏地址', detail: '浏览器已结束检测，未暴露公网 IP（本地地址已通过 mDNS 隐藏）' };
  }
  return { label: '未返回公网 IP', detail: sample.termination === 'ice_complete' ? '浏览器已结束检测，但没有返回可用于对照的公网 IP' : '本次没有取得可用于对照的公网 IP' };
}

export function chainDisplay(chain, { idle = false, scanning = false } = {}) {
  if (idle) return { label: '代理节点', detail: pending(scanning, '读取').label };
  if (chain?.status === 'complete' && chain.nodes?.length) {
    const names = chain.nodes.map(node => node.name);
    return { label: names[0], detail: names.length > 1 ? `→ ${names.slice(1).join(' → ')}` : '默认规则节点', available: true,
      title: `${names.join(' → ')}；来自代理软件默认规则配置，尚未验证各入口实际经过的节点` };
  }
  return { label: '节点信息未读取', detail: '查看原因', title: chain?.error || '本次未能读取代理软件的节点信息' };
}

export const durationLabel = durationMs => Number.isFinite(durationMs) ? `${(durationMs / 1000).toFixed(1)} 秒` : '—';

export function networkTypeDisplay(networkType, report, scanning = false) {
  if (!report || report.status === 'idle') return { ...pending(scanning, '检测'), tone: 'neutral' };
  if (!networkType || networkType === '未判定' || networkType === '未检测') {
    return { label: '未判定', tone: 'neutral', detail: '第三方情报源未明确标注网络类型' };
  }
  const sourceNote = report.networkTypeSource ? `（来源：${report.networkTypeSource}）` : '';
  if (networkType === '住宅 / 家宽') return { label: networkType, tone: 'success', detail: `情报库标注为住宅/家宽网络${sourceNote}` };
  if (['受控服务器', 'Tor 出口'].includes(networkType)) return { label: networkType, tone: 'warning', detail: `情报库标注为 ${networkType}${sourceNote}` };
  return { label: networkType, tone: 'info', detail: `情报库标注为 ${networkType}${sourceNote}` };
}

export function purityDisplay(purity, report, scanning = false) {
  if (!report || report.status === 'idle') return { ...pending(scanning, '检测'), tone: 'neutral' };
  if (!purity || !Number.isInteger(purity.score)) {
    return { label: '未获取到', tone: 'neutral', detail: '第三方纯净度接口未返回风险评分' };
  }
  const score = purity.score;
  const sourceText = Array.isArray(purity.sources) && purity.sources.length
    ? purity.sources.map(s => `${s.name} ${s.score}/100`).join('、')
    : '';
  const subnetNote = Number.isInteger(purity.subnetDevices) && purity.subnetDevices > 0
    ? `；同 /24 子网观测到 ${purity.subnetDevices} 台代理设备`
    : '';
  const flagged = Boolean(purity.isProxy || purity.isVpn || purity.isTor);
  const detail = `第三方风险分 ${score}/100（越低越纯净${sourceText ? `：${sourceText}` : ''}）${subnetNote}；仅供参考，非官方封号概率`;

  if (score >= 75) return { label: `高风险 · ${score}/100`, tone: 'critical', detail };
  if (score >= 45) return { label: `风险偏高 · ${score}/100`, tone: 'warning', detail };
  if (flagged) return { label: `代理特征 · ${score}/100`, tone: 'warning', detail };
  if (score >= 16) return { label: `一般 · ${score}/100`, tone: 'info', detail };
  return {
    label: `较纯净 · ${score}/100`,
    tone: purity.isDatacenter === false ? 'success' : 'info',
    detail,
  };
}
