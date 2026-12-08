import { isPublicIPv4, isPublicIPv6 } from './probes.js';

const sourceIds = ['web', 'mac', 'terminal'];
const complete = sample => sample?.status === 'complete';
const text = value => typeof value === 'string' && value.trim().length > 0;
const neutral = (label = '待检测') => ({ tone: 'neutral', label });

// A missing finding is not a pass. The engine must have assessed this rule.
function evaluated(risk, id) {
  return risk?.total === 9 && Number.isInteger(risk.completed) && risk.completed > 0
    && Array.isArray(risk.unknowns) && risk.completed + risk.unknowns.length === risk.total
    && !risk.unknowns.some(item => item.id === id);
}

function sourceFor(report, id) {
  const matches = Array.isArray(report.sources) ? report.sources.filter(source => source?.id === id) : [];
  return matches.length === 1 ? matches[0] : undefined;
}

function observedIPv4(source) {
  return complete(source) && (!source.addressFamily || source.addressFamily === 'IPv4') && isPublicIPv4(source.ip);
}

function observedGeo(source) {
  if (!observedIPv4(source)) return false;
  if (source.geo) {
    return complete(source.geo) && (!source.geo.ip || source.geo.ip === source.ip)
      && text(source.geo.countryCode || source.countryCode);
  }
  return text(source.geoSource) && text(source.countryCode);
}

function publicCandidate(candidate) {
  if (!candidate || (candidate.status !== undefined && !complete(candidate)) || !['srflx', 'relay'].includes(candidate.type)) return false;
  const family = isPublicIPv4(candidate.address) ? 'IPv4' : isPublicIPv6(candidate.address) ? 'IPv6' : null;
  return family && (!candidate.addressFamily || candidate.addressFamily === family);
}

/** Presentation only: success describes the assessed field, never account safety. */
export function getFieldVisual(report = {}, risk, field) {
  report = report && typeof report === 'object' ? report : {};
  const finding = risk?.fields?.[field];
  if (finding && ['critical', 'warning'].includes(finding.level)) return { tone: finding.level, label: finding.label };

  const sourceField = /^source\.(web|mac|terminal)\.(ip|location)$/.exec(field || '');
  if (sourceField) {
    const source = sourceFor(report, sourceField[1]);
    if (!observedIPv4(source)) return neutral('未取得样本');
    if (sourceField[2] === 'ip') return { tone: 'success', label: '已取得地址' };
    if (!observedGeo(source)) return neutral('归属待查询');
    return evaluated(risk, 'egress-region')
      ? { tone: 'success', label: '已核对' }
      : { tone: 'info', label: '归属待核实' };
  }

  if (field === 'device.macRegion') {
    return evaluated(risk, 'mac-region') && (text(report.regionCode) || text(report.region))
      ? { tone: 'success', label: '已核对' } : neutral('地区待核实');
  }
  if (['device.browserTimeZone', 'device.macTimeZone'].includes(field)) {
    const value = report[field.slice('device.'.length)] ?? report.timeZone;
    return evaluated(risk, 'time-zone') && text(value)
      ? { tone: 'success', label: '时区一致' } : neutral('时区待对照');
  }
  if (field === 'network.ipv6') {
    const sample = report.ipv6;
    return complete(sample) && (!sample.addressFamily || sample.addressFamily === 'IPv6') && isPublicIPv6(sample.ip)
      ? { tone: 'info', label: '已取得地址' } : neutral('未取得样本');
  }
  if (field === 'network.webrtc') {
    const sample = report.webRTC;
    const candidates = complete(sample) && Array.isArray(sample.candidates) ? sample.candidates.filter(publicCandidate) : [];
    if (!candidates.length) return neutral('未取得样本');
    if (evaluated(risk, 'webrtc')) return { tone: 'success', label: '已完成对照' };
    return { tone: 'info', label: candidates.some(candidate => candidate.type === 'srflx') ? '候选待对照' : '已取得中继地址' };
  }

  const signals = report.riskSignals || {};
  if (field === 'intelligence.blacklist') {
    return evaluated(risk, 'blacklist') && complete(signals.blacklist) && signals.blacklist.listed === false
      ? { tone: 'success', label: '未命中' } : neutral('待查询');
  }
  if (field === 'intelligence.abuse') {
    return evaluated(risk, 'abuse') && complete(signals.abuse) && signals.abuse.count === 0
      ? { tone: 'success', label: '无记录' } : neutral('待查询');
  }
  if (field === 'intelligence.privacy') {
    const privacy = signals.privacy;
    if (!evaluated(risk, 'privacy') || !complete(privacy) || !['vpn', 'proxy', 'tor'].every(key => typeof privacy[key] === 'boolean')) return neutral('待查询');
    return ['vpn', 'proxy', 'tor'].some(key => privacy[key])
      ? { tone: 'info', label: '已识别标签' } : { tone: 'success', label: '未识别标签' };
  }
  const privacyField = /^intelligence\.(vpn|proxy|tor)$/.exec(field || '');
  if (privacyField) {
    const privacy = signals.privacy;
    const value = privacy?.[privacyField[1]];
    if (!complete(privacy) || typeof value !== 'boolean') return neutral('待查询');
    return value ? { tone: 'info', label: '已识别' } : { tone: 'success', label: '未识别' };
  }
  return neutral();
}

/** Consistency is independent of region eligibility or other risk findings. */
export function getEgressVisual(report = {}, risk) {
  if (!evaluated(risk, 'egress-comparison') || !sourceIds.every(id => observedIPv4(sourceFor(report || {}, id)))) return neutral('待对照');
  return risk.findings?.some(finding => finding.id === 'egress-mismatch')
    ? { tone: 'warning', label: '出口不一致' }
    : { tone: 'success', label: '出口一致' };
}
