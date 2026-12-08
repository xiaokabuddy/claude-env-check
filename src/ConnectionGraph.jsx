import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ReactFlow, Handle, MarkerType, Position } from '@xyflow/react';
import { ArrowRight, Browser, Desktop, GlobeHemisphereWest, Plugs, ShareNetwork, TerminalWindow } from '@phosphor-icons/react';
import { getFieldVisual } from './status';
import { isPublicIPv4 } from './probes';
import { chainDisplay } from './presentation';
import { CountryFlag } from './ui';
import '@xyflow/react/dist/base.css';
import './ConnectionGraph.css';

const GRAPH_WIDTH = 980;
const CANVAS_HEIGHT = 174;
const ROW_STEP = 56;
const NODE_HEIGHT = 42;
const stages = [
  { kind: 'entry', label: '检测入口', x: 0, width: 164 },
  { kind: 'configuration', label: '代理方式（配置）', x: 220, width: 206 },
  { kind: 'upstream', label: '代理节点（配置参考）', x: 484, width: 228 },
  { kind: 'outlet', label: '实测公网出口', x: 770, width: 210 },
];
const entryDefinitions = [
  { id: 'web', label: '浏览器', icon: Browser },
  { id: 'mac', label: 'Mac 系统请求', icon: Desktop },
  { id: 'terminal', label: '检测进程（curl）', icon: TerminalWindow },
];
const knownOff = value => typeof value === 'string' && /^(未设置|未配置|已关闭)$/.test(value);
const unknown = value => typeof value !== 'string' || !value.trim() || /^(未检测|未读取|未能读取|未取得|待|查询失败)/.test(value);
const rowValue = (rows, label) => (Array.isArray(rows) ? rows.find(row => row[0] === label)?.[1] : undefined);

function systemConfiguration(report, scanning) {
  const idle = !report || report.status === 'idle';
  // The probe is HTTPS. An HTTP-only setting cannot establish its proxy path.
  const value = rowValue(report?.connection, 'HTTPS 代理');
  const configured = !idle && !unknown(value) && !knownOff(value);
  return {
    kind: 'configuration',
    label: 'HTTPS 系统配置',
    detail: idle ? (scanning ? '正在读取…' : '等待检测') : unknown(value) ? '未能读取' : knownOff(value) ? '未设置代理' : value,
    tone: configured ? 'info' : 'neutral',
    icon: Plugs,
    title: `HTTPS 系统配置（浏览器与 Mac 共用）：${idle ? '等待检测' : (value || '未能读取')}；本次实际路径未验证`,
  };
}

function terminalConfiguration(report, scanning) {
  const idle = !report || report.status === 'idle';
  const keys = ['https_proxy', 'HTTPS_PROXY', 'all_proxy', 'ALL_PROXY'];
  const values = keys.map(key => ({ key, value: rowValue(report?.terminalProxy, key) }));
  const configured = values.find(({ value }) => !unknown(value) && !knownOff(value));
  const route = rowValue(report?.connection, 'IPv4 默认路由');
  const tunnels = rowValue(report?.connection, '隧道接口');
  const routeTunnel = typeof route === 'string' && /^utun\d+$/.test(route.trim()) ? route.trim() : '';
  const hasTunnel = Boolean(routeTunnel) || (typeof tunnels === 'string' && /\butun\d+\b/.test(tunnels));
  const noEnvVars = values.every(({ value }) => knownOff(value));

  const detail = idle
    ? (scanning ? '正在读取…' : '等待检测')
    : configured
      ? configured.value
      : noEnvVars
        ? routeTunnel
          ? `未设变量 · 路由经 ${routeTunnel}`
          : hasTunnel
            ? '未设变量 · 发现隧道接口'
            : '未设置代理变量'
        : '未能读取';

  return {
    kind: 'configuration',
    label: configured && !idle ? `环境变量 ${configured.key}` : '进程环境变量',
    detail,
    tone: (configured || hasTunnel) && !idle ? 'info' : 'neutral',
    icon: Plugs,
    title: configured && !idle
      ? `检测进程已设置 ${configured.key}=${configured.value}；本次实际路径未验证`
      : routeTunnel
        ? `检测进程未设置代理环境变量，但系统 IPv4 默认路由指向隧道接口 ${routeTunnel}（常见于 TUN 模式接管）`
        : hasTunnel
          ? `检测进程未设置代理环境变量，本机存在隧道接口（${tunnels}），流量可能经隧道转发`
          : `检测进程代理环境变量：${detail}`,
  };
}

function buildTopologyModel(report, risk, scanning) {
  const idle = report?.status === 'idle';
  const upstreamInfo = chainDisplay(report?.proxyChain, { idle, scanning });
  const sysConfig = systemConfiguration(report, scanning);
  const termConfig = terminalConfiguration(report, scanning);
  const rawNodes = !idle && report?.proxyChain?.status === 'complete' ? (report.proxyChain.nodes || []) : [];

  const hops = rawNodes.length >= 2
    ? [
        { role: '中转', name: rawNodes.slice(0, -1).map(n => n.name).join(' → ') },
        { role: '落地', name: rawNodes[rawNodes.length - 1].name },
      ]
    : rawNodes.length === 1
      ? [{ role: '节点', name: rawNodes[0].name }]
      : null;

  const shortClient = (report?.proxyChain?.client || '').split(' / ')[0] || '代理软件';
  const upstream = {
    ...upstreamInfo,
    kind: 'upstream',
    hops,
    meta: rawNodes.length >= 2
      ? `${shortClient} · ${rawNodes.length} 跳链式代理`
      : rawNodes.length === 1
        ? `${shortClient} · 默认节点`
        : '配置参考',
    icon: ShareNetwork,
    tone: upstreamInfo.available ? 'info' : 'neutral',
  };

  const entries = entryDefinitions.map(entry => {
    const matches = report?.sources?.filter(source => source.id === entry.id) || [];
    const source = matches.length === 1 ? matches[0] : null;
    const observed = source?.status === 'complete' && (!source.addressFamily || source.addressFamily === 'IPv4') && isPublicIPv4(source.ip);
    const visual = observed ? getFieldVisual(report, risk, `source.${entry.id}.ip`) : { tone: 'neutral', label: '未取得样本' };
    return {
      id: entry.id,
      entry: { ...entry, kind: 'entry', tone: 'neutral' },
      configuration: entry.id === 'terminal' ? termConfig : sysConfig,
      outlet: {
        kind: 'outlet',
        label: observed ? source.ip : idle ? (scanning ? '正在获取 IP…' : '公网 IP') : '未获取到 IP',
        detail: observed ? (source.location || '归属地暂未查到') : idle ? (scanning ? '正在连接服务' : '检测后显示') : (source?.error || '本次未取得样本'),
        countryCode: observed ? source.countryCode : '',
        observed,
        icon: GlobeHemisphereWest,
        tone: idle && scanning ? 'info' : visual.tone,
        title: observed
          ? `${entry.label} · ${source.ip} · ${source.location || '归属地暂未查到'} · ${visual.label}`
          : `${entry.label} · ${idle ? (scanning ? '正在获取公网 IP' : '点击右上角「开始检测」') : (source?.error || '本次未获取到公网 IP')}`,
      },
    };
  });

  return { entries, sysConfig, termConfig, upstream };
}

function ConnectionHandle({ type }) {
  return <Handle type={type} position={type === 'target' ? Position.Left : Position.Right} isConnectable={false} className="ipgraph-pin" />;
}

function NodeCard({ data }) {
  const Icon = data.icon;
  return (
    <div
      className={`ipgraph-card ipgraph-${data.kind} ipgraph-tone-${data.tone || 'neutral'}`}
      title={data.title || data.label}
    >
      {Icon && (
        <span className="ipgraph-icon-wrap" aria-hidden="true">
          <Icon className="ipgraph-node-icon" size={15} weight={data.kind === 'upstream' ? 'regular' : 'duotone'} />
        </span>
      )}
      <span className="ipgraph-node-copy">
        {data.meta && <em className="ipgraph-node-meta">{data.meta}</em>}
        {data.hops ? (
          <div className="ipgraph-hops">
            {data.hops.map((hop, index) => (
              <div key={`${hop.role}-${index}`} className="ipgraph-hop">
                <span className="ipgraph-hop-role">{hop.role}</span>
                <strong title={hop.name}>{hop.name}</strong>
              </div>
            ))}
          </div>
        ) : (
          <>
            <strong className={data.kind === 'outlet' && data.observed ? 'ipgraph-address' : ''}>{data.label}</strong>
            {data.detail && (
              <span className={data.kind === 'configuration' ? 'ipgraph-address' : ''}>
                {data.countryCode && <CountryFlag code={data.countryCode} />}
                <span>{data.detail}</span>
              </span>
            )}
          </>
        )}
      </span>
    </div>
  );
}

function GraphNode({ data }) {
  return (
    <>
      {data.kind !== 'entry' && <ConnectionHandle type="target" />}
      <NodeCard data={data} />
      {data.kind !== 'outlet' && <ConnectionHandle type="source" />}
    </>
  );
}

const nodeTypes = { inspection: GraphNode };
const proOptions = { hideAttribution: true };

function diagramData(model, scanning) {
  const strokeColor = scanning ? 'rgba(104, 168, 255, 0.62)' : 'rgba(148, 163, 184, 0.36)';
  const edgeStyle = { stroke: strokeColor, strokeWidth: 1.25, strokeDasharray: '4 4' };
  const markerEnd = { type: MarkerType.ArrowClosed, color: strokeColor, width: 11, height: 11 };

  const nodes = [
    // Column 1: 3 entries
    ...model.entries.map((row, index) => ({
      id: `entry-${row.id}`,
      type: 'inspection',
      position: { x: stages[0].x, y: index * ROW_STEP },
      width: stages[0].width,
      height: NODE_HEIGHT,
      data: row.entry,
    })),
    // Column 2: 2 deduplicated proxy configurations
    {
      id: 'config-system',
      type: 'inspection',
      position: { x: stages[1].x, y: ROW_STEP / 2 },
      width: stages[1].width,
      height: NODE_HEIGHT,
      data: model.sysConfig,
    },
    {
      id: 'config-terminal',
      type: 'inspection',
      position: { x: stages[1].x, y: ROW_STEP * 2 },
      width: stages[1].width,
      height: NODE_HEIGHT,
      data: model.termConfig,
    },
    // Column 3: 1 shared default proxy node hub (configuration reference)
    {
      id: 'upstream-shared',
      type: 'inspection',
      position: { x: stages[2].x, y: 40 },
      width: stages[2].width,
      height: 74,
      data: model.upstream,
    },
    // Column 4: 3 independently measured public outlets
    ...model.entries.map((row, index) => ({
      id: `outlet-${row.id}`,
      type: 'inspection',
      position: { x: stages[3].x, y: index * ROW_STEP },
      width: stages[3].width,
      height: NODE_HEIGHT,
      data: row.outlet,
    })),
  ];

  const links = [
    ['entry-web', 'config-system'],
    ['entry-mac', 'config-system'],
    ['entry-terminal', 'config-terminal'],
    ['config-system', 'upstream-shared'],
    ['config-terminal', 'upstream-shared'],
    ['upstream-shared', 'outlet-web'],
    ['upstream-shared', 'outlet-mac'],
    ['upstream-shared', 'outlet-terminal'],
  ];

  const edges = links.map(([source, target]) => ({
    id: `${source}__${target}`,
    source,
    target,
    type: 'default',
    animated: false,
    className: 'ipgraph-flow-edge',
    style: edgeStyle,
    markerEnd,
  }));

  return { nodes, edges };
}

function CompactRoutes({ model }) {
  return (
    <div className="ipgraph-compact-wrap" aria-label="各入口的配置与出口观测">
      <div className="ipgraph-compact-shared">
        <span className="ipgraph-compact-label">默认代理节点 · 配置参考</span>
        <NodeCard data={model.upstream} />
      </div>
      <ul className="ipgraph-routes">
        {model.entries.map(row => (
          <li key={row.id} className="ipgraph-route">
            <div className="ipgraph-route-entry">
              <NodeCard data={row.entry} />
            </div>
            <div className="ipgraph-route-steps">
              <NodeCard data={row.configuration} />
              <ArrowRight className="ipgraph-route-arrow" size={13} aria-hidden="true" />
              <NodeCard data={row.outlet} />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ConnectionGraph({ report, risk, scanning = false }) {
  const box = useRef(null);
  const [width, setWidth] = useState(0);
  const model = useMemo(() => buildTopologyModel(report, risk, scanning), [report, risk, scanning]);
  const { nodes, edges } = useMemo(() => diagramData(model, scanning), [model, scanning]);

  useLayoutEffect(() => {
    const element = box.current;
    const measure = () => setWidth(element.getBoundingClientRect().width);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const compact = width > 0 && width < 780;
  const innerWidth = Math.max(0, width - 24);
  const zoom = Math.min(innerWidth / GRAPH_WIDTH, 1);
  const offset = 12 + (innerWidth - GRAPH_WIDTH * zoom) / 2;
  const totalGraphHeight = (entryDefinitions.length - 1) * ROW_STEP + NODE_HEIGHT;
  const viewport = { x: offset, y: (CANVAS_HEIGHT - totalGraphHeight * zoom) / 2, zoom };

  return (
    <div
      ref={box}
      className={`ipgraph ${compact ? 'ipgraph-compact' : ''}`}
      data-scanning={scanning}
      aria-label="代理配置与实测公网出口；中间链路未验证"
      aria-busy={scanning}
    >
      {width > 0 && (
        compact ? (
          <CompactRoutes model={model} />
        ) : (
          <div className="ipgraph-stage">
            <div className="ipgraph-stage-labels" aria-hidden="true">
              {stages.map(stage => (
                <span key={stage.kind} style={{ left: offset + stage.x * zoom, width: stage.width * zoom }}>
                  {stage.label}
                </span>
              ))}
            </div>
            <div className="ipgraph-canvas">
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={nodeTypes}
                proOptions={proOptions}
                viewport={viewport}
                nodesDraggable={false}
                nodesConnectable={false}
                nodesFocusable={false}
                edgesFocusable={false}
                elementsSelectable={false}
                panOnDrag={false}
                panOnScroll={false}
                zoomOnScroll={false}
                zoomOnPinch={false}
                zoomOnDoubleClick={false}
                preventScrolling={false}
                autoPanOnNodeFocus={false}
                minZoom={0.75}
                maxZoom={1}
                aria-label="配置与出口观测图"
              />
            </div>
          </div>
        )
      )}
    </div>
  );
}
