// Product-defined review priorities, not Anthropic's scoring or a ban probability.
// This intentionally bounded policy snapshot leaves unverified countries unknown.
const SUPPORTED = new Set('US SG JP GB DE FR CA AU TW KR IN NL IE NZ'.split(' '));
const UNSUPPORTED = new Set('CN HK MO RU BY IR KP CU SY'.split(' '));
const POLICY_URL = 'https://www.anthropic.com/legal/supported-regions';
const RULE_VERSION = '2026-11-30.2';
const EXPECTED_SOURCES = ['web', 'mac', 'terminal'];
const REGION_NAMES = {
  中国: 'CN', 中国大陆: 'CN', 中华人民共和国: 'CN', '中国（大陆）': 'CN', '中国(大陆)': 'CN',
  新加坡: 'SG', 美国: 'US', 日本: 'JP', 英国: 'GB', 德国: 'DE', 法国: 'FR', 加拿大: 'CA',
  澳大利亚: 'AU', 台湾: 'TW', '中国台湾': 'TW', 韩国: 'KR', 印度: 'IN', 荷兰: 'NL', 爱尔兰: 'IE', 新西兰: 'NZ',
  香港: 'HK', 中国香港: 'HK', 澳门: 'MO', 中国澳门: 'MO', 俄罗斯: 'RU', 白俄罗斯: 'BY', 伊朗: 'IR', 朝鲜: 'KP', 古巴: 'CU', 叙利亚: 'SY',
};

const countryStatus = code => SUPPORTED.has(code) ? 'supported' : UNSUPPORTED.has(code) ? 'unsupported' : 'unknown';
const countryCode = value => typeof value === 'string' ? value.trim().toUpperCase() : '';
const isIPv4 = value => typeof value === 'string' && /^\d+\.\d+\.\d+\.\d+$/.test(value)
  && value.split('.').every(part => Number(part) <= 255 && String(Number(part)) === part);
// The browser bundle cannot use node:net. Parse all eight IPv6 words explicitly,
// including compressed and embedded-IPv4 forms; reject ports, zones and hostnames.
function ipv6Words(value) {
  if (typeof value !== 'string' || !value || value !== value.trim() || /[%\[\]]/.test(value)) return null;
  let address = value.toLowerCase();
  if (address.includes('.')) {
    const split = address.lastIndexOf(':');
    const tail = address.slice(split + 1);
    if (split < 0 || !isIPv4(tail)) return null;
    const bytes = tail.split('.').map(Number);
    address = `${address.slice(0, split + 1)}${((bytes[0] << 8) | bytes[1]).toString(16)}:${((bytes[2] << 8) | bytes[3]).toString(16)}`;
  }
  if (!/^[0-9a-f:]+$/.test(address)) return null;
  const halves = address.split('::');
  if (halves.length > 2) return null;
  const groups = part => part === '' ? [] : part.split(':');
  const left = groups(halves[0]), right = halves.length === 2 ? groups(halves[1]) : [];
  if (![...left, ...right].every(word => /^[0-9a-f]{1,4}$/.test(word))) return null;
  const length = left.length + right.length;
  if (halves.length === 1 ? length !== 8 : length >= 8) return null;
  return [...left.map(word => parseInt(word, 16)), ...Array(8 - length).fill(0), ...right.map(word => parseInt(word, 16))];
}

function isPublicIPv4(value) {
  if (!isIPv4(value)) return false;
  const [a, b, c, d] = value.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 168 || b === 0 && c === 2 || b === 88 && c === 99)) return false;
  if (a === 192 && b === 0 && c === 0 && d !== 9 && d !== 10) return false;
  if (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100) || a === 203 && b === 0 && c === 113) return false;
  return true;
}

function isPublicIPv6(value) {
  const words = ipv6Words(value);
  if (!words) return false;
  // Conservative public-address eligibility, based on IANA special-purpose
  // registries (2025-10-09). Eligibility is not a guarantee of reachability.
  // https://www.iana.org/assignments/iana-ipv6-special-registry/
  if (words[0] === 0x64 && words[1] === 0xff9b && words.slice(2, 6).every(word => word === 0)) {
    return isPublicIPv4(`${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`);
  }
  if (words[0] < 0x2000 || words[0] > 0x3fff) return false;
  if (words[0] === 0x2001 && words[1] === 0x0db8 || words[0] === 0x3fff && words[1] < 0x1000) return false;
  if (words[0] === 0x2002) return false; // 6to4: global reachability is not assured.
  if (words[0] === 0x2001 && words[1] < 0x0200) {
    if (words[1] === 1 && words.slice(2, 7).every(word => word === 0) && [1, 2, 3].includes(words[7])) return true;
    return words[1] === 3 || words[1] === 4 && words[2] === 0x0112 || words[1] >= 0x20 && words[1] <= 0x3f;
  }
  return true;
}

const publicFamily = value => isPublicIPv4(value) ? 'IPv4' : isPublicIPv6(value) ? 'IPv6' : null;
const canonicalIP = value => isIPv4(value) ? value : ipv6Words(value)?.map(word => word.toString(16)).join(':');
const successfulSource = source => source && (source.status === undefined || source.status === 'complete');
const matchingFamily = (sample, family) => sample?.addressFamily === undefined || sample.addressFamily === family;

function observedCountry(sample) {
  if (!sample) return '';
  const geo = sample.geo;
  if (geo && (geo.status !== undefined && geo.status !== 'complete' || geo.ip && canonicalIP(geo.ip) !== canonicalIP(sample.ip))) return '';
  return countryCode(sample.countryCode || geo?.countryCode);
}

function comparableMetadata(samples, family) {
  const targets = samples.map(sample => sample.target);
  const dates = samples.map(sample => Date.parse(sample.date));
  const sessions = samples.map(sample => sample.sessionId);
  return targets.every(target => typeof target === 'string' && target.length > 0 && target === targets[0])
    && samples.every(sample => sample.addressFamily === family)
    && dates.every(Number.isFinite) && Math.max(...dates) - Math.min(...dates) <= 30_000
    && (sessions.every(session => session === undefined) || sessions.every(session => typeof session === 'string' && session && session === sessions[0]));
}
const validTimeZone = value => {
  if (typeof value !== 'string' || !value.trim()) return null;
  try { return new Intl.DateTimeFormat('en', { timeZone: value }).resolvedOptions().timeZone; }
  catch { return null; }
};
const isComplete = signal => signal?.status === 'complete';

/**
 * Evaluate only facts carried by this report. Unknown observations never become
 * passes; settings and intelligence labels never establish the user's location.
 * `complete` is coverage of these nine rules, not of every displayed parameter.
 */
export function evaluateRisk(report = {}) {
  report = report && typeof report === 'object' ? report : {};
  const findings = [], unknowns = [], fields = {};
  let completed = 0, hasEvidence = false;
  const addUnknown = (id, field, label) => unknowns.push({ id, field, label });
  const addFinding = finding => {
    hasEvidence = true;
    findings.push(finding);
    if (fields[finding.field]?.level !== 'critical') fields[finding.field] = finding;
  };
  const copyField = (field, finding) => { fields[field] = finding; };
  const known = () => { completed += 1; hasEvidence = true; };
  const sources = Array.isArray(report.sources) ? report.sources : [];
  const byId = Object.fromEntries(EXPECTED_SOURCES.map(id => [id, sources.find(source => source?.id === id)]));
  const observedSources = EXPECTED_SOURCES.map(id => byId[id]).filter(source => successfulSource(source) && matchingFamily(source, 'IPv4')
    && (source.status === undefined || report.demo === true ? isIPv4(source.ip) : isPublicIPv4(source.ip)));
  const recognizedSources = observedSources.filter(source => countryStatus(observedCountry(source)) !== 'unknown');
  const unsupportedSources = recognizedSources.filter(source => countryStatus(observedCountry(source)) === 'unsupported');
  const ipv6 = report.ipv6;
  const validIPv6 = isComplete(ipv6) && matchingFamily(ipv6, 'IPv6') && isPublicIPv6(ipv6.ip);
  const ipv6Country = validIPv6 ? observedCountry(ipv6) : '';
  const unsupportedIPv6 = countryStatus(ipv6Country) === 'unsupported';
  const rtc = typeof report.webRTC === 'object' && report.webRTC ? report.webRTC : { status: report.webRTC, candidates: report.webRTCCandidates };
  const publicCandidates = isComplete(rtc) && Array.isArray(rtc.candidates) ? rtc.candidates.filter(candidate => candidate
    && successfulSource(candidate) && ['srflx', 'relay'].includes(candidate.type) && publicFamily(candidate.address)
    && matchingFamily(candidate, publicFamily(candidate.address))) : [];
  const reflectedCandidates = publicCandidates.filter(candidate => candidate.type === 'srflx');
  const unsupportedRTC = reflectedCandidates.filter(candidate => countryStatus(observedCountry({ ...candidate, ip: candidate.address })) === 'unsupported');
  const geographicConcern = unsupportedSources.length > 0 || unsupportedIPv6 || unsupportedRTC.length > 0;
  if (recognizedSources.length) hasEvidence = true;
  if (recognizedSources.length === EXPECTED_SOURCES.length) known();
  else addUnknown('egress-region', 'source.web.location', '出口地区待补全');
  if (unsupportedSources.length) {
    const source = unsupportedSources[0];
    const finding = {
      id: 'unsupported-egress', field: `source.${source.id}.ip`, label: '出口地区未受支持', level: 'critical', points: 70,
      reason: '观测出口归属落在当前核实的未支持地区。IP 归属是网络节点线索，不证明用户实际所在地；需结合来源与实际使用地区核实。',
      evidence: unsupportedSources.map(item => `${item.name || item.id} · ${item.ip} · ${item.location || item.countryCode}`).join('；'),
      sourceUrl: POLICY_URL,
    };
    addFinding(finding);
    unsupportedSources.forEach(item => {
      copyField(`source.${item.id}.ip`, finding);
      copyField(`source.${item.id}.location`, finding);
    });
  }
  if (unsupportedIPv6) addFinding({
    id: 'unsupported-ipv6', field: 'network.ipv6', label: 'IPv6 地区未受支持', level: 'critical',
    points: unsupportedSources.length ? 0 : 70,
    reason: '有效 IPv6 出口的归属查询指向未支持地区。它是该网络路径的地区线索，不证明用户实际所在地；与其他地区线索同组计分。',
    evidence: `${ipv6.ip} · ${ipv6.location || ipv6Country}`, sourceUrl: POLICY_URL,
  });
  if (unsupportedRTC.length) addFinding({
    id: 'unsupported-webrtc-region', field: 'network.webrtc', label: 'WebRTC 地区线索', level: 'critical',
    points: unsupportedSources.length || unsupportedIPv6 ? 0 : 70,
    reason: '已取得的 WebRTC 服务器反射地址归属指向未支持地区。这是该网络路径的地区线索，不证明用户实际所在地，也不等同于泄漏；与其他地区线索同组计分。',
    evidence: unsupportedRTC.map(candidate => `srflx ${candidate.address} · ${candidate.location || observedCountry({ ...candidate, ip: candidate.address })}`).join('；'),
    sourceUrl: POLICY_URL,
  });

  const displayedRegion = typeof report.region === 'string' ? report.region.trim() : '';
  const displayCode = REGION_NAMES[displayedRegion] || (/^[A-Za-z]{2}$/.test(displayedRegion) ? countryCode(displayedRegion) : '');
  const explicitRegionCode = countryCode(report.regionCode);
  const regionConflict = displayCode && explicitRegionCode && displayCode !== explicitRegionCode;
  const region = regionConflict ? '' : explicitRegionCode || displayCode;
  if (countryStatus(region) === 'unknown') addUnknown('mac-region', 'device.macRegion', regionConflict ? 'Mac 地区值待核对' : 'Mac 地区待核实');
  else {
    known();
    if (countryStatus(region) === 'unsupported') addFinding({
      id: 'mac-region-signal', field: 'device.macRegion', label: '地区线索', level: 'critical',
      // Both country findings represent one regional concern; never double count.
      points: geographicConcern ? 0 : 10,
      reason: 'Mac 地区设置指向未支持地区，需要核实。设置不证明实际所在地，也不是官方公布的独立封禁条件。',
      evidence: `这台 Mac · 地区设置：${displayedRegion || region}`, sourceUrl: POLICY_URL,
    });
  }

  const sourceSamples = EXPECTED_SOURCES.map(id => byId[id]);
  const sourceMetadata = sourceSamples.map(source => ({
    target: source?.target ?? report.target, addressFamily: source?.addressFamily ?? report.addressFamily,
    date: source?.date ?? report.date, sessionId: source?.sessionId ?? report.sessionId,
  }));
  const duplicateSources = EXPECTED_SOURCES.some(id => sources.filter(source => source?.id === id).length > 1);
  const sourceSessionPresent = sourceSamples.every(source => source?.status === undefined)
    || sourceMetadata.every(sample => typeof sample.sessionId === 'string' && sample.sessionId.length > 0);
  const comparable = !duplicateSources && observedSources.length === EXPECTED_SOURCES.length
    && sourceSessionPresent
    && comparableMetadata(sourceMetadata, 'IPv4');
  if (!comparable) addUnknown('egress-comparison', 'source.terminal.ip', '三入口对照待补全');
  else {
    known();
    const different = sourceSamples.filter(source => source.ip !== byId.web.ip);
    if (different.length) {
      const finding = {
        id: 'egress-mismatch', field: `source.${different[0].id}.ip`, label: '出口不一致', level: 'warning', points: 20,
        reason: '同一目标、IPv4 和采样窗口下，不同入口使用了不同出口。需要核对路径；差异本身不是官方公布的封禁条件。',
        evidence: sourceSamples.map(source => `${source.name || source.id} ${source.ip}`).join('；'),
      };
      addFinding(finding);
      different.forEach(source => {
        // A regional policy warning takes priority over an orange path warning.
        if (!fields[`source.${source.id}.ip`]) copyField(`source.${source.id}.ip`, finding);
        if (!fields[`source.${source.id}.location`]) copyField(`source.${source.id}.location`, finding);
      });
    }
  }

  const ipTimeZone = validTimeZone(report.ipTimeZone);
  const browserTimeZone = validTimeZone(report.browserTimeZone ?? report.timeZone);
  const macTimeZone = validTimeZone(report.macTimeZone ?? report.timeZone);
  if (!observedSources.some(source => source.id === 'web') || !ipTimeZone || !browserTimeZone || !macTimeZone) addUnknown('time-zone', 'device.macTimeZone', '时区对照待补全');
  else {
    known();
    const differentFields = [
      browserTimeZone !== ipTimeZone && 'device.browserTimeZone',
      macTimeZone !== ipTimeZone && 'device.macTimeZone',
    ].filter(Boolean);
    if (differentFields.length) {
      const finding = {
        id: 'time-zone-mismatch', field: differentFields[0], label: '时区差异', level: 'warning', points: 5,
        reason: '设备时区与 IP 归属时区不同，可能源于旅行、远程网络或个人设置；时区不会改变 IP，也不是官方公布的独立封禁条件。',
        evidence: `浏览器 ${browserTimeZone}；Mac ${macTimeZone}；IP ${ipTimeZone}`,
      };
      addFinding(finding);
      differentFields.forEach(field => copyField(field, finding));
    }
  }

  if (validIPv6 && countryStatus(ipv6Country) !== 'unknown') known();
  else addUnknown('ipv6', 'network.ipv6', validIPv6 ? 'IPv6 归属待核实' : 'IPv6 出口待采样');
  // TURN relay candidates identify a relay server, not the client's public exit.
  const comparedCandidates = reflectedCandidates.filter(candidate => {
    const family = publicFamily(candidate.address);
    const baseline = family === 'IPv4' ? observedSources.find(source => source.id === 'web') : validIPv6 ? ipv6 : null;
    if (!baseline) return false;
    const candidateSession = candidate.sessionId ?? rtc.sessionId;
    const baselineSession = baseline.sessionId ?? report.sessionId;
    // New RTC observations require explicit session and per-observation target/time.
    if (!candidateSession || !baselineSession) return false;
    return comparableMetadata([
      { target: candidate.target ?? rtc.target, addressFamily: family, date: candidate.date ?? rtc.date, sessionId: candidateSession },
      { target: baseline.target ?? report.target, addressFamily: baseline.addressFamily ?? (family === 'IPv4' ? report.addressFamily : 'IPv6'), date: baseline.date ?? report.date, sessionId: baselineSession },
    ], family);
  });
  if (reflectedCandidates.length > 0 && comparedCandidates.length === reflectedCandidates.length) known();
  else addUnknown('webrtc', 'network.webrtc', reflectedCandidates.length ? 'WebRTC 路径待对照'
    : publicCandidates.some(candidate => candidate.type === 'relay') ? 'WebRTC 仅取得中继地址' : 'WebRTC 待采样');
  const differentRTC = comparedCandidates.filter(candidate => {
    const baseline = publicFamily(candidate.address) === 'IPv4' ? byId.web : ipv6;
    return canonicalIP(candidate.address) !== canonicalIP(baseline.ip);
  });
  if (differentRTC.length) addFinding({
    id: 'webrtc-path-mismatch', field: 'network.webrtc', label: 'WebRTC 路径差异', level: 'warning',
    points: findings.some(finding => finding.id === 'egress-mismatch') ? 0 : 20,
    reason: '同一检测目标、会话、地址族和采样窗口下，WebRTC 服务器反射地址与 HTTPS 出口不同。属于需要核查的路径差异，不代表必然泄漏或封号；与三入口差异同组计分。',
    evidence: differentRTC.map(candidate => `srflx ${candidate.address}；HTTPS ${(publicFamily(candidate.address) === 'IPv4' ? byId.web : ipv6).ip}`).join('；'),
  });

  const blacklist = report.riskSignals?.blacklist;
  if (!isComplete(blacklist) || typeof blacklist.listed !== 'boolean') addUnknown('blacklist', 'intelligence.blacklist', '黑名单待查询');
  else {
    known();
    if (blacklist.listed) addFinding({
      id: 'blacklist-hit', field: 'intelligence.blacklist', label: '黑名单记录', level: 'warning', points: 10,
      reason: '该情报来源报告名单命中，需要核对具体库和类别；通用 IP 名单不是 Claude 官方封禁依据。',
      evidence: blacklist.source || '已查询来源返回命中',
    });
  }
  const abuse = report.riskSignals?.abuse;
  if (!isComplete(abuse) || !Number.isInteger(abuse.count) || abuse.count < 0) addUnknown('abuse', 'intelligence.abuse', '滥用记录待查询');
  else {
    known();
    if (abuse.count > 0) addFinding({
      id: 'abuse-reports', field: 'intelligence.abuse', label: '滥用举报记录', level: 'warning', points: 5,
      reason: '指定回溯窗口中有滥用举报，是通用 IP 历史线索；不能直接推断 Claude 账号封禁。',
      evidence: `${abuse.days || 90} 天内 ${abuse.count} 次举报${abuse.source ? ` · ${abuse.source}` : ''}`,
    });
  }
  const privacy = report.riskSignals?.privacy;
  if (isComplete(privacy) && ['vpn', 'proxy', 'tor'].every(key => typeof privacy[key] === 'boolean')) known();
  else addUnknown('privacy', 'intelligence.privacy', '代理标签待查询');

  const complete = unknowns.length === 0;
  const rawScore = findings.reduce((sum, finding) => sum + finding.points, 0);
  const score = hasEvidence ? Math.min(100, rawScore) : null;
  const level = score === null ? 'neutral' : geographicConcern || score >= 60 ? 'critical'
    : score > 0 ? 'warning' : complete ? 'clear' : 'neutral';
  const label = level === 'critical' ? '高关注' : level === 'warning' ? '需核查'
    : level === 'clear' ? '未发现规则命中' : score === null ? '待评估' : '待补全';
  return { score, rawScore, level, label, complete, completed, total: 9, findings, unknowns, fields, ruleVersion: RULE_VERSION };
}
