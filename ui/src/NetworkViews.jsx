import { useEffect, useId, useState } from 'react';
import {
  Activity,
  ArrowRightLeft,
  Unplug,
  Bell,
  Check,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  LayoutGrid,
  List,
  Network,
  Pin,
  Search,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react';
import { api } from './api';
import { ClosedCases, IncidentDetails, ShiftSummary } from './IncidentDesk';
import { Topology } from './DeviceAdmin';

import { Hardware } from './EquipmentArt';
export { Hardware };

function ManufacturerMark({ name, l, edit }) {
  const key = 'homeii.brand.' + name.toLowerCase().trim();
  const [logo, set] = useState(() => {
    try {
      return localStorage.getItem(key) || '';
    } catch {
      return '';
    }
  });
  const [failed, fail] = useState(false);
  function save(data) {
    try {
      localStorage.setItem(key, data);
      set(data);
      fail(false);
    } catch {
      fail(true);
    }
  }
  return (
    <div className="z-toolbar">
      {logo.startsWith('data:image/png;base64,') ? (
        <img
          src={logo}
          alt={name}
          onError={() => fail(true)}
          style={{ maxWidth: 106, maxHeight: 34, objectFit: 'contain' }}
        />
      ) : (
        <strong dir="auto" style={{ letterSpacing: '.07em', textTransform: 'uppercase', color: 'var(--z-copper)' }}>
          {name}
        </strong>
      )}
      {edit && (
        <details>
          <summary>{l('לוגו יצרן', 'Manufacturer logo')}</summary>
          <small>{l('קובץ PNG עד 96KB, בדפדפן זה בלבד', 'PNG up to 96 KB, this browser only')}</small>
          <input
            type="file"
            accept="image/png"
            aria-label={l('בחירת לוגו', 'Choose logo')}
            onChange={(e) => {
              const f = e.target.files[0];
              if (!f) return;
              if (f.type !== 'image/png' || f.size > 98304) {
                fail(true);
                return;
              }
              const r = new FileReader();
              r.onload = () =>
                r.result.startsWith('data:image/png;base64,iVBORw0KGgo') ? save(r.result) : fail(true);
              r.onerror = () => fail(true);
              r.readAsDataURL(f);
            }}
          />
          {logo && (
            <button type="button" onClick={() => save('')}>
              {l('הסרת לוגו', 'Remove logo')}
            </button>
          )}
          {failed && <small role="alert">{l('לא ניתן להציג את הקובץ', 'Could not display file')}</small>}
        </details>
      )}
    </div>
  );
}

export function confidenceLabel(match, l) {
  return ({
    matched:l('התאמת זהות חזקה','Strong identity match'),
    partial:l('זיהוי חלקי','Partial match'),
    address:l('כתובת בלבד','Address only'),
    conflict:l('זיהוי סותר','Conflicting evidence'),
  })[match];
}

export function IdentityFacts({ device, l, admin = false }) {
  const sources = {
    host: l('שרת הניטור המקומי','Local monitoring host'),
    zabbix: 'Zabbix',
    manual: l('הזנה ידנית', 'Manual entry'),
    ha_mac: 'Home Assistant · MAC',
    ha_ip: l('הצעה לפי IP ב־Home Assistant', 'Home Assistant · IP hint'),
    interface_dns: 'DNS',
    discovery_dns: 'DNS',
    network_hint: l('זיהוי לפי פרטי הרשת','Network identity hint'),
  };
  const fields = [
    ['reported_name', l('שם מדווח', 'Reported name')],
    ['hostname', l('שם מארח', 'Hostname')],
    ['platform', l('מערכת הפעלה', 'Operating system')],
    ['machine', l('פלטפורמה', 'Platform')],
    [
      'manufacturer',
      device.manufacturer_inferred
        ? l('יצרן משוער לפי הדגם', 'Manufacturer inferred from model')
        : l('יצרן המכשיר', 'Device manufacturer'),
    ],
    ['model', l('דגם', 'Model')],
    ['serial', l('מספר סידורי', 'Serial number')],
    ['firmware', l('קושחה', 'Firmware')],
    ['provider', l('חיבור', 'Integration')],
    ['shape', l('מבנה מצלמה', 'Camera body')],
    ['resolution', l('רזולוציה', 'Resolution')],
    ['recorder', l('מקליט', 'Recorder')],
    ['channel', l('ערוץ', 'Channel')],
    ['switch', l('מתג', 'Switch')],
    ['port', l('פורט במתג', 'Switch port')],
    ['poe', 'PoE'],
  ];
  const distinct = new Set(fields.filter(([key]) => device[key]).map(([key]) => device.field_sources?.[key]));
  const origin = (k) => sources[k] || k;
  const shared = distinct.size === 1 && origin([...distinct][0]);
  return (
    <>
      {device.confidence && <small className="z-fact">{confidenceLabel(device.confidence,l)}</small>}
      {device.manufacturer && admin && (
        <ManufacturerMark key={device.manufacturer} name={device.manufacturer} edit={admin} l={l} />
      )}
      {device.video_conflict && (
        <small role="alert">
          {l('אי התאמה בין מקורות הזיהוי. בדקו את המלאי.', 'Conflicting equipment identities. Check inventory.')}
        </small>
      )}
      {device.inventory_stamp && (
        <small>
          {l('עדכון מלאי', 'Inventory updated')} · {new Date(device.inventory_stamp * 1000).toLocaleString()}
        </small>
      )}
      {shared && (
        <small className="z-fact">
          <span>{shared}</span>
        </small>
      )}
      {fields.map(([key, label]) =>
        device[key] ? (
          <small className="z-fact" key={key}>
            {label} · <bdi>{device[key]}</bdi> {!shared && <span>{origin(device.field_sources?.[key])}</span>}
          </small>
        ) : null
      )}
      {device.private_mac && <small>{l('כתובת MAC פרטית', 'Locally administered MAC')}</small>}
      {device.video_history?.length > 0 && (
        <details>
          <summary>{l('שינויים במלאי', 'Inventory changes')}</summary>
          {[...device.video_history].reverse().map((change, i) => (
            <p key={i}>
              {new Date(change.stamp * 1000).toLocaleDateString()} ·{' '}
              {fields.find(([key]) => key === change.field)?.[1] || 'IP'} ·{' '}
              <bdi dir="ltr">
                {change.from} → {change.to}
              </bdi>
            </p>
          ))}
        </details>
      )}
    </>
  );
}

export function Switcher({ items, value, onChange, label }) {
  return (
    <div className="z-switch" role="group" aria-label={label}>
      {items.map(([key, text, Icon]) => (
        <button key={key} aria-pressed={value === key} onClick={() => onChange(key)}>
          {Icon && <Icon size={16} />}
          {text}
        </button>
      ))}
    </div>
  );
}

export function Pager({ page, total, size, onChange, l }) {
  const last = Math.ceil(total / size);
  if (last <= 1) return null;
  return (
    <div className="z-pagination">
      <button disabled={page <= 1} aria-label={l('הקודם', 'Previous')} onClick={() => onChange(page - 1)}>
        <ChevronRight />
      </button>
      <bdi dir="ltr">
        {page} / {last}
      </bdi>
      <button disabled={page >= last} aria-label={l('הבא', 'Next')} onClick={() => onChange(page + 1)}>
        <ChevronLeft />
      </button>
    </div>
  );
}

export function Status({ status, stale, stateName, l }) {
  return (
    <span className={`z-state z-${stale ? 'unknown' : status}`}>
      {stale ? l('מידע לא עדכני', 'Stale data') : stateName(status)}
    </span>
  );
}

export function Dial({ counts, stale, l }) {
  const n = counts?.total || 0;
  const marks = n && n < 48 ? Math.ceil(48 / n) * n : Math.min(120, n || 60);
  const colors = ['offline', 'unknown', 'maintenance', 'paused', 'online'];
  return (
    <div className="z-dial">
      <svg viewBox="0 0 240 240" aria-hidden="true">
        {Array.from({ length: marks }, (_, i) => {
          let cut = 0;
          const color = stale || !n ? 'unknown' : colors.find((k) => (cut += counts[k] || 0) > (i * n) / marks);
          return (
            <line
              key={i}
              x1="120"
              y1="10"
              x2="120"
              y2={color === 'offline' ? 30 : 25}
              className={'z-' + color}
              stroke="var(--tone)"
              strokeLinecap="round"
              strokeWidth={Math.min(5, 265 / marks)}
              transform={`rotate(${(-(i + 0.5) * 360) / marks} 120 120)`}
            />
          );
        })}
      </svg>
      <strong>{stale || !counts ? '—' : counts.online}</strong>
      <span>{stale || !counts ? l('אין נתונים עדכניים', 'No fresh data') : l('זמינים מתוך ', 'Online of ') + n}</span>
    </div>
  );
}

export function Categories({
  snapshot,
  stale,
  l,
  open,
  view,
  setView,
  groupName,
  openDevice,
  groups = snapshot?.groups || [],
  categoryPage = 1,
  setCategoryPage,
}) {
  const counts = snapshot?.counts;
  const size = 6;
  const current = Math.min(categoryPage, Math.max(1, Math.ceil(groups.length / size)));
  const map = view === 'map' && groups.length > 0 && groups.length <= 6;
  return (
    <>
      {groups.length > 0 && (
        <Switcher
          label={l('תצוגת קטגוריות', 'Category view')}
          value={view}
          onChange={setView}
          items={[
            ['tiles', l('אריחים', 'Tiles'), LayoutGrid],
            ...(groups.length <= 6 ? [['map', l('מפה', 'Map'), Network]] : []),
            ['links', l('קשרים', 'Topology'), Activity],
          ]}
        />
      )}
      {view === 'links' ? (
        <Topology {...{ l, openDevice, stale }} updated={snapshot.updated_at} />
      ) : (
        <div className={map ? 'z-map' : 'z-grid z-categories'}>
          {map && <Dial counts={counts} stale={stale} l={l} />}
          {groups.slice((current - 1) * size, current * size).map((group, i) => {
            const tone = stale
              ? 'unknown'
              : group.offline
                ? 'offline'
                : group.affected
                  ? 'warn'
                  : group.online === group.total
                    ? 'online'
                    : 'unknown';
            const row = groups.length <= 2 ? 2 : groups.length <= 4 ? (i < 2 ? 1 : 3) : Math.floor(i / 2) + 1;
            return (
              <button
                key={group.name}
                data-tone={group.tone}
                className={`z-category z-${tone}`}
                onClick={() => open(group.name)}
                style={map ? { '--row': row, '--col': i % 2 ? 3 : 1 } : undefined}
              >
                <Hardware name={group.name} type={group.equipment_type} />
                <span className="z-category-info">
                  <strong>{groupName(group.name)}</strong>
                  <span className="z-state">
                    <bdi dir="ltr">
                      {stale ? '—' : group.online || 0} / {group.total}
                    </bdi>
                  </span>
                </span>
                {map && (
                  <svg className="z-link" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
                    <path
                      d={`M0 50 C50 50 40 ${50 + (2 - row) * 43} 100 ${50 + (2 - row) * 43}`}
                      stroke="currentColor"
                      strokeWidth="1.25"
                      vectorEffect="non-scaling-stroke"
                      fill="none"
                    />
                  </svg>
                )}
              </button>
            );
          })}
        </div>
      )}
      {view !== 'links' && (
        <Pager l={l} size={size} total={groups.length} page={current} onChange={setCategoryPage} />
      )}
    </>
  );
}

export function moveLabel(state, l) {
  return ({
    verified:l('התאמה חוזרת ל־MAC רשום','Repeated registered MAC match'),
    seen:l('התאמה ראשונה','First match'),
    learned:l('MAC נלמד · נדרש אימות ידני','Learned MAC · verify manually'),
    conflict:l('התנגשות כתובת או זהות','Address or identity conflict'),
    unseen:l('אין התאמה עדכנית','No current match'),
  })[state] || '';
}

export function EventEvidence({event:e, l, compact=false}) {
  if (e.suppressed || e.reading_stale || e.related_to) return null;
  const r=e.reading;
  let hint;
  if(e.service==='ip_changed' && e.move_state) {
    hint=moveLabel(e.move_state,l);
  } else if(e.possible_address) {
    hint=<>{l('כתובת אפשרית חדשה','Possible new address')} · <bdi>{e.possible_address}</bdi> · {l('אמתו מול הנתב','Verify with router')}</>;
  } else if(e.identity_conflict) {
    hint=l('ה־MAC השתנה. בדקו אם הוחלף הציוד.','MAC changed. Check for a replacement.');
  } else if(e.service) {
    if(e.recorder?.status==='offline')hint=l('המקליט לא זמין. בדקו את החיבור שלו תחילה.','Recorder offline. Check its connection first.');
    else if(e.recorder_storage)hint=l('המקליט מדווח על בעיית אחסון. בדקו את הדיסקים והמקום הפנוי.','Recorder storage alert. Check disks and free space.');
    else if(!compact && e.advice && !e.service.startsWith('anomaly.'))hint=l(...e.advice);
  }
  const showValue=r && r.value!=null && r.unit!=='bool';
  if(!showValue && !hint)return null;
  return <small className="z-diagnosis">
    {showValue && <><bdi dir="ltr">{r.value} {r.unit}</bdi>
      {r.limit!=null && <> · {l('סף','Limit')} <bdi dir="ltr">{r.limit} {r.unit}</bdi></>}</>}
    {showValue && hint && ' · '}{hint}
  </small>;
}

export function serviceTitle(code, label, l) {
  if (code.startsWith('missing.')) return l('אין דיווח · ', 'Missing · ') + label;
  if (code.startsWith('anomaly.')) return l('חריגה · ', 'Unusual · ') + label;
  return (
    {
      video_ok: l('וידאו לא זמין', 'Video unavailable'),
      disk_ok: l('תקלה בדיסק', 'Disk fault'),
      controller_ok: l('הבקר אינו זמין', 'Controller unavailable'),
      automation_ok: l('כשל באוטומציה', 'Automation failed'),
      provider_ok: l('תקלה בחיבור לספק', 'Provider connection failed'),
      service_ok: l('השירות אינו זמין', 'Service unavailable'),
      recording_age: l('הקלטה לא עדכנית', 'Recording overdue'),
      patch_ok: l('נדרש עדכון', 'Update required'),
      policy_ok: l('חריגה מהמדיניות', 'Policy violation'),
      supported: l('ציוד ללא תמיכה', 'Unsupported equipment'),
    }[code] || label
  );
}

export function Incidents({
  events,
  stale,
  busy,
  canAcknowledge,
  onAck,
  onService,
  compactSize = 4,
  save,
  onDevice,
  time,
  l,
  compact,
  truncated,
}) {
  const [filter, setFilter] = useState('all');
  const [page, setPage] = useState(1);
  const closed = filter === 'closed' && canAcknowledge && !compact;
  const shift = filter === 'unassigned' || filter === 'late';
  const linked = new Map();
  for (const event of events) {
    if (!event.symptom) continue;
    if (!linked.has(event.related_to)) linked.set(event.related_to, []);
    linked.get(event.related_to).push(event);
  }
  const choose = (value) => {
    setFilter(value);
    setPage(1);
  };
  const urgent = (e) => !stale && !e.suppressed && !e.related_to && !e.reading_stale &&
    (e.service==='ip_changed' ? 'move' : e.diagnosis ? 'disconnect' : '');
  const priority = (e) =>
    Number(!e.suppressed) * 64 + Number(!!urgent(e)) * 32 +
    Number(e.severity || 0) * 4 +
    Number(Boolean(e.escalated && !e.acknowledged)) * 2 +
    Number(!e.acknowledged);
  const rows = events
    .filter((e) => !e.related_to || (!e.symptom && !compact && !shift && filter !== 'all'))
    .filter((e) =>
      shift
        ? !e.suppressed && (filter === 'late' ? e.escalated && !e.acknowledged : !e.owner)
        : compact || filter === 'all' || (filter === 'ack') === e.acknowledged
    )
    .sort(
      (a, b) => priority(b) - priority(a) || (b.impact?.length || 0) - (a.impact?.length || 0) || a.since - b.since
    );
  const size = compact ? compactSize : 12;
  const current = Math.min(page, Math.max(1, Math.ceil(rows.length / size)));
  return (
    <div className={compact ? 'z-stack z-compact-events' : 'z-stack'}>
      <div className="z-between">
        <h2>
          {closed ? l('תקלות רשת שנפתרו', 'Recovered network incidents') : l('תקלות פתוחות', 'Active incidents')}{' '}
          <small>
            {closed ? '' : stale ? '—' : rows.length}
            {truncated ? '+' : ''}
          </small>
          {!compact && !stale && !truncated && filter==='all' && linked.size>0 &&
            <small className="z-merged">{l('מתוך','of')} {events.length} {l('התראות','alerts')} · {events.filter(e=>e.symptom).length} {l('מדדים קובצו לפי ניתוק','readings grouped by outage')}</small>}
        </h2>
        {compact && <Pager l={l} page={current} total={rows.length} size={size} onChange={setPage} />}
        {!compact && (
          <Switcher
            label={l('מצב הטיפול', 'Incident status')}
            value={filter}
            onChange={choose}
            items={[
              ['all', l('הכול', 'All')],
              ['new', l('ממתינות', 'Pending')],
              ['ack', l('בטיפול', 'Acknowledged')],
              ...(shift
                ? [[filter, filter === 'late' ? l('בהסלמה', 'Escalated') : l('ללא אחראי', 'Unassigned')]]
                : []),
              ...(canAcknowledge ? [['closed', l('נפתרו', 'Recovered')]] : []),
            ]}
          />
        )}
      </div>
      {!compact && canAcknowledge && <ShiftSummary {...{ events, l, stale, truncated }} onFilter={choose} />}
      {closed ? (
        <ClosedCases {...{ l, time }} />
      ) : (
        <>
          {!rows.length && (
            <div className="z-empty">
              {stale ? <CircleHelp /> : <ShieldCheck />}
              {stale
                ? l('מצב האירועים אינו ידוע', 'Incident state unavailable')
                : l('אין אירועים בתצוגה', 'No matching incidents')}
            </div>
          )}
          <div className={compact ? 'z-incidents' : 'z-stack'}>
            {rows.slice((current - 1) * size, current * size).map((e) => {
              const kind = urgent(e);
              const critical = kind || e.severity >= 4;
              const Icon = kind==='move' ? ArrowRightLeft : kind==='disconnect' ? Unplug : critical ? TriangleAlert : e.severity > 1 ? Activity : Bell;
              return (
                <article
                  key={e.id}
                  data-priority={kind || undefined}
                  className={'z-event z-' + (stale || e.suppressed ? 'unknown' : critical ? 'offline' : 'warn')}
                >
                  <span className="z-bubble">
                    <Icon size={21} />
                  </span>
                  <div className="z-grow">
                    <strong dir="auto">{kind==='disconnect' ? l('ניתוק התקן','Device disconnected') : e.service ? serviceTitle(e.service, l(...e.label), l) : e.name}</strong>
                    {kind==='disconnect' && !e.hostids?.length && <small dir="auto">{e.name}</small>}
                    {kind==='move' && e.old_ip && e.new_ip
                      ? <small><bdi dir="ltr">{e.old_ip} → {e.new_ip}</bdi>{compact && <bdi> · {e.hosts?.[e.hostids?.[0]]}</bdi>}</small>
                      : e.service && (
                      <small>
                        <bdi>{e.name}</bdi> · {e.origin}
                        {e.reading_stale && l(' · דיווח ישן, נדרש אימות', ' · Old reading, verify status')}
                        {!stale && e.network_status === 'online' && l(' · יש מענה ברשת', ' · Network reachable')}
                        {!stale && e.network_status === 'offline' && l(' · אין מענה ברשת', ' · Network offline')}
                      </small>
                    )}
                    <small>
                      {critical ? l('קריטי', 'Critical') : l('לתשומת לב', 'Attention')} · {time(e.since)}
                      {e.suppressed && l(' · מושתק', ' · Suppressed')}
                      {e.acknowledged && l(' · בטיפול', ' · Acknowledged')}
                      {e.owner && ' · ' + e.owner}
                      {!e.acknowledged && !!e.escalated && <b className="z-late">{l(' · הסלמה', ' · Escalated')}</b>}
                    </small>
                    {e.hostids?.length > 0 && !(compact && e.service) && (
                      <div className="z-linked">
                        {e.hostids.map((id) => (
                          <button key={id} disabled={busy} onClick={() => onDevice(id)}>
                            {e.hosts?.[id] || '#' + id}
                          </button>
                        ))}
                      </div>
                    )}
                    {!stale && <EventEvidence event={e} {...{l,compact}}/>}
                    {!compact && !stale && linked.has(e.id) && <details className="z-symptoms">
                      <summary>{l('מדדים חסרים','Missing measurements')} · {linked.get(e.id).length}</summary>
                      <div className="z-linked">
                        {linked.get(e.id).map(item=><button key={item.id} disabled={busy} onClick={()=>onService(item.case_id)}>
                          {l(...item.label)}{item.hostids[0]!==e.hostids[0] && ' · '+item.hosts[item.hostids[0]]}
                        </button>)}
                      </div>
                    </details>}
                    {!stale && e.upstream_failure && <button onClick={()=>onDevice(e.upstream_failure.id)}>
                      {l('בדקו קודם את החיבור','Check upstream first')} · {e.upstream_failure.name}
                    </button>}
                    {!stale && e.uplink && (
                      <small className="z-diagnosis">
                        <bdi>{e.uplink.name}</bdi> · {l('פורט', 'Port')} <bdi>{e.uplink.port}</bdi> ·{' '}
                        {e.uplink.up ? l('פעיל', 'Up') : l('מנותק', 'Down')}
                        {!compact && (
                          <>
                            {' '}
                            {e.uplink.watts!=null && <>· <bdi>{e.uplink.watts} W</bdi> </>}
                            {e.uplink.errors!=null && <>· {l('שגיאות', 'Errors')} {e.uplink.errors} </>}·{' '}
                            {time(e.uplink.stamp)}
                          </>
                        )}
                      </small>
                    )}
                    {!compact && !stale && e.recorder && (
                      <div className="z-linked">
                        <button disabled={busy} onClick={() => onDevice(e.recorder.id)}>
                          {l('מקליט', 'Recorder')} · {e.recorder.name}
                          {e.recorder.port && ' · ' + l('ערוץ', 'Channel') + ' ' + e.recorder.port}
                          {e.recorder.status === 'offline' && l(' · ללא מענה', ' · Offline')}
                        </button>
                      </div>
                    )}
                    {!compact && !e.service && (
                      <IncidentDetails
                        key={e.id + (e.owner || '')}
                        event={e}
                        canEdit={canAcknowledge}
                        {...{ save, stale, busy, onDevice, l, time }}
                      />
                    )}
                    {compact && !!e.impact?.length && (
                      <small>
                        {l('מקור משוער', 'Possible source')} · {e.impact.length}{' '}
                        {l('התקנים מושפעים', 'affected devices')}
                      </small>
                    )}
                  </div>
                  {e.service && canAcknowledge && (
                    <button disabled={busy || stale} onClick={() => onService(e.case_id)}>
                      {l('לפרטי הטיפול', 'Review case')}
                    </button>
                  )}
                  {!e.service && !e.acknowledged && canAcknowledge && (
                    <button disabled={busy || stale} onClick={() => onAck(e.id)}>
                      <Check size={15} />
                      {l('קבלת טיפול', 'Acknowledge')}
                    </button>
                  )}
                </article>
              );
            })}
          </div>
          {!compact && <Pager l={l} page={current} total={rows.length} size={size} onChange={setPage} />}
        </>
      )}
    </div>
  );
}

function Trend({ device, trends, l }) {
  const points = trends?.series?.[device.id];
  const id = useId();
  if (!points?.length) return <small>{l('אין מגמה', 'No trend')}</small>;
  const max = Math.max(1, ...points.map((p) => p[1]));
  let prev;
  const path = points
    .map(([stamp, value]) => {
      const move = prev == null || stamp - prev > Math.max(90, device.check_interval * 2);
      prev = stamp;
      return (move ? 'M' : 'L') + ((stamp - trends.from) / 900) * 156 + ' ' + (34 - (30 * value) / max) + 'l.1 0';
    })
    .join(' ');
  return (
    <svg
      className="z-trend"
      viewBox="0 0 158 38"
      preserveAspectRatio="none"
      role="img"
      aria-label={l('זמן תגובה ב־15 הדקות האחרונות', 'Response time in the last 15 minutes')}
    >
      <title>
        {l('שיא', 'Peak')} {Math.max(...points.map((p) => p[1]))} ms
      </title>
      <defs>
        <linearGradient id={id}>
          <stop stopColor="var(--tone)" stopOpacity=".6" />
          <stop offset="1" stopColor="var(--tone)" />
        </linearGradient>
      </defs>
      <path
        d={path}
        fill="none"
        stroke={`url(#${id})`}
        strokeWidth="1.8"
        vectorEffect="non-scaling-stroke"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function Devices({
  metric,
  rows,
  total,
  stale,
  loading,
  open,
  changeIcon,
  checkGroup,
  busy,
  time,
  l,
  labels,
  stateName,
  groups,
  group,
  groupName,
  search,
  filter,
  onFilter,
  page,
  size,
  onPage,
  layout,
  setLayout,
  events,
}) {
  const [trends, setTrends] = useState(null);
  const ids = rows
    .filter((d) => d.metric_items?.icmppingsec)
    .map((d) => d.id)
    .join(',');
  useEffect(() => {
    setTrends(null);
    if (!ids || stale) return;
    let cancelled = false,
      pending = false;
    async function refresh() {
      if (pending) return;
      pending = true;
      try {
        const next = await api('/engine/trends?ids=' + ids);
        if (!cancelled) setTrends(next);
      } catch {
        if (!cancelled) setTrends(null);
      } finally {
        pending = false;
      }
    }
    refresh();
    const timer = setInterval(refresh, 30000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [ids, stale]);
  const affected = new Set(events.flatMap((e) => e.hostids || []));
  return (
    <div className="z-stack">
      <div className="z-between">
        <div className="z-between">
          <h2>
            {group == null ? l('כל ההתקנים', 'All devices') : groupName(group)} <small>{loading ? '…' : total}</small>
          </h2>
          {group != null && checkGroup && (
            <button disabled={busy || loading || stale} onClick={checkGroup}>
              {l('בדיקת קטגוריה', 'Check category')}
            </button>
          )}
          {group != null && changeIcon && (
            <button onClick={changeIcon}>{l('אייקון הקטגוריה', 'Category icon')}</button>
          )}
        </div>
        <Switcher
          label={l('תצוגת התקנים', 'Device layout')}
          items={[
            ['tiles', l('אריחים', 'Tiles'), LayoutGrid],
            ['list', l('רשימה', 'List'), List],
          ]}
          value={layout}
          onChange={setLayout}
        />
      </div>
      <div className="z-toolbar">
        <label className="z-search">
          <Search size={17} />
          <input
            type="search"
            value={search}
            aria-label={l('חיפוש התקן', 'Search devices')}
            placeholder={l('שם, כתובת או מיקום', 'Name, address or location')}
            onChange={(e) => onFilter('search', e.target.value)}
          />
        </label>
        <select
          aria-label={l('קטגוריה', 'Category')}
          value={group == null ? '' : ':' + group}
          onChange={(e) => onFilter('group', e.target.value ? e.target.value.slice(1) : null)}
        >
          <option value="">{l('כל הקטגוריות', 'All categories')}</option>
          {groups.map((g) => (
            <option key={g.name} value={':' + g.name}>
              {groupName(g.name)}
            </option>
          ))}
        </select>
        <select
          value={filter}
          aria-label={l('סינון מצב', 'Filter state')}
          onChange={(e) => onFilter('state', e.target.value)}
        >
          <option value="">{l('כל המצבים', 'All states')}</option>
          <option value="affected">{l('עם אירוע פתוח', 'Active incident')}</option>
          {Object.keys(labels).map((key) => (
            <option key={key} value={key}>
              {stateName(key)}
            </option>
          ))}
        </select>
      </div>
      <div className={layout === 'tiles' ? 'z-grid' : 'z-list'}>
        {rows.map((d) => {
          const issue = affected.has(d.id) && d.status === 'online';
          const live = !stale && d.status === 'online';
          const status = issue ? 'warn' : d.status;
          const state = stale ? l('מידע לא עדכני', 'Stale data') : stateName(status);
          return (
            <button
              key={d.id}
              className={'z-unit z-' + (stale ? 'unknown' : status)}
              onClick={() => open(d)}
              aria-label={[d.name, d.local_host && d.reported_name, d.ip, state, live && d.latency_ms != null ? d.latency_ms + ' ms' : '']
                .filter(Boolean)
                .join(' · ')}
            >
              <div className="z-unit-main">
                <div className="z-copy">
                  <strong dir="auto">
                    {d.pinned && <Pin size={13} aria-label={l('נעוץ','Pinned')} />} {d.local_host && d.name===d.ip ? d.reported_name : d.name}
                    {d.local_host && d.name!==d.ip && d.name!==d.reported_name && <small> · {d.reported_name}</small>}
                    {d.critical && ' !'}
                  </strong>
                  <bdi dir="ltr">{d.ip}</bdi>
                  <Status status={status} stale={stale} l={l} stateName={stateName} />
                </div>
                <Hardware device={d} />
              </div>
              {layout === 'list' && (
                <div className="z-copy">
                  <span>{d.groups.join(', ')}</span>
                  <small>{d.location}</small>
                </div>
              )}
              <div className="z-sample">
                <bdi dir="ltr">
                  {metric === 'loss' ? (
                    live && d.loss_percent != null ? (
                      d.loss_percent + '%'
                    ) : (
                      '—'
                    )
                  ) : live && d.latency_ms != null ? (
                    <>
                      {d.latency_ms} <small>ms</small>
                    </>
                  ) : (
                    '—'
                  )}
                </bdi>
                {!stale &&
                  (metric === 'loss' ? (
                    live && d.loss_percent != null && <meter min="0" max="100" value={d.loss_percent} />
                  ) : (
                    <Trend device={d} trends={trends} l={l} />
                  ))}
              </div>
              {layout === 'list' && <small>{time(d.last_check)}</small>}
            </button>
          );
        })}
      </div>
      {!rows.length && (
        <div className="z-empty">
          {loading ? l('טוען…', 'Loading…') : l('אין התקנים בתצוגה', 'No matching devices')}
        </div>
      )}
      <div className="z-between">
        <small>{l('זמן תגובה · 15 דקות אחרונות', 'Response time · Last 15 minutes')}</small>
        <Pager page={page} size={size} total={total} onChange={onPage} l={l} />
      </div>
    </div>
  );
}
