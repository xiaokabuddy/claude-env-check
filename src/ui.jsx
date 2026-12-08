import { Browser, CheckCircle, Desktop, TerminalWindow, WarningCircle } from '@phosphor-icons/react';

export function Status({ tone = 'neutral', children, badge = false, title, icon = true }) {
  const showCheck = icon && tone === 'success';
  const showWarning = icon && (tone === 'warning' || tone === 'critical');
  const showDot = icon && !showCheck && !showWarning;
  return (
    <span className={`${badge ? 'status-badge' : 'status-value'} status-${tone}`} title={title}>
      {showCheck && <CheckCircle size={14} weight="fill" aria-hidden="true" />}
      {showWarning && <WarningCircle size={14} weight="fill" aria-hidden="true" />}
      {showDot && <i className="status-dot" aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}

export function CountryFlag({ code }) {
  if (!/^[A-Z]{2}$/.test(code || '')) return null;
  const flag = String.fromCodePoint(...[...code].map(letter => letter.charCodeAt(0) + 127397));
  return <span className="country-flag" aria-hidden="true">{flag}</span>;
}

export function SectionTitle({ id, icon: Icon, tone = 'neutral', children }) {
  return (
    <h2 id={id} className={`section-title tone-${tone}`}>
      {Icon && <Icon className="section-heading-icon" size={16} weight="duotone" aria-hidden="true" />}
      <span>{children}</span>
    </h2>
  );
}

export function FieldLabel({ children, icon: Override }) {
  return (
    <span className="field-label">
      {Override && <Override size={14} aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}

export function SourceLabel({ id, children }) {
  const Icon = { web: Browser, mac: Desktop, terminal: TerminalWindow }[id];
  return (
    <span className={`source-label source-${id}`}>
      {Icon && <Icon size={14} weight="duotone" aria-hidden="true" />}
      <span>{children}</span>
    </span>
  );
}
