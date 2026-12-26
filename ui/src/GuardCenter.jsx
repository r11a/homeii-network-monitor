import { useEffect, useState } from 'react';
import {
  Activity,
  Camera,
  Check,
  ChevronDown,
  House,
  ShieldCheck,
  TriangleAlert,
  Settings2,
  Network,
  Building2,
  ListChecks,
} from 'lucide-react';
import { api } from './api';
import { Pager, Switcher, serviceTitle, moveLabel } from './NetworkViews';
import Connections from './GuardConnections';
import NetworkOverview from './NetworkOverview';
import './guard.css';

const kinds = {
  camera: ['מצלמה', 'Camera'],
  recorder: ['מקליט', 'Recorder'],
  switch: ['מתג', 'Switch'],
  wifi: ['רשת אלחוטית', 'Wi-Fi'],
  iot: ['בית חכם', 'Smart home'],
  server: ['שרת', 'Server'],
  wan: ['קו אינטרנט', 'Internet'],
  other: ['כללי', 'General'],
};
const bands = {
  network: [Network, 'רשת', 'Network'],
  video: [Camera, 'וידאו', 'Video'],
  home: [House, 'בית חכם', 'Smart home'],
  policy: [ShieldCheck, 'מדיניות', 'Policy'],
};
const names = (l, key) => (kinds[key] ? l(...kinds[key]) : key);
const fmt = (n) =>
  n == null ? '—' : new Intl.NumberFormat('en', { maximumFractionDigits: 2, notation: 'compact' }).format(n);
function reading(v, field, l) {
  if (v == null) return '—';
  if (field?.unit === 'bool') return v ? l('כן', 'Yes') : l('לא', 'No');
  return fmt(v) + ' ' + (field?.unit || '');
}

function useData(path, reload) {
  const [data, set] = useState(null);
  const [error, fail] = useState(false);
  useEffect(() => {
    if (!path) return;
    let gone = false,
      running = false;
    const read = async () => {
      if (running) return;
      running = true;
      try {
        const result = await api(path);
        if (!gone) {
          set({ path, result });
          fail(false);
        }
      } catch {
        if (!gone) fail(true);
      } finally {
        running = false;
      }
    };
    read();
    const timer = setInterval(read, 30000);
    return () => {
      gone = true;
      clearInterval(timer);
    };
  }, [path, reload]);
  return [data?.path === path ? data.result : null, error];
}

export function NetworkDashboard({ l, reload, stale, onDevice }) {
  const [revision,refresh] = useState(0);
  const [data, error] = useData('/engine/network-overview', reload+'-'+revision);
  if (error || stale) return <div className="z-warning" role="alert">
    {l('אין תמונת רשת עדכנית. בדקו את החיבור למנוע הניטור.', 'Network readings unavailable. Check the monitoring engine.')}
  </div>;
  if (!data) return <p>{l('טוען נתוני רשת…','Loading network readings…')}</p>;
  return <NetworkOverview {...{data,l,onDevice}} refresh={()=>refresh(v=>v+1)}/>;
}

function Scores({ data, l, onSelect, selection, canAcknowledge }) {
  return (
    <div className="g-scores">
      {Object.entries(bands).map(([key, [Icon, he, en]]) => {
        const s = data.scores[key],
          v = s.value;
        return (
          <button
            key={key}
            className={'g-score g-' + key}
            disabled={key === 'policy' && !canAcknowledge}
            title={
              key === 'policy' && !canAcknowledge
                ? l('פירוט למורשי טיפול בלבד', 'Details for operators only')
                : undefined
            }
            onClick={() => onSelect(key)}
            aria-pressed={selection === key}
          >
            <span className="g-dial" style={{ '--arc': (v || 0) * 3.6 + 'deg' }}>
              <Icon size={19} />
            </span>
            <span>
              <small>{l(he, en)}</small>
              <strong dir="ltr">{v == null ? '—' : v + '%'}</strong>
            </span>
            <bdi title={l('בדיקות עם מידע מתוך כלל הבדיקות', 'Checks with data out of all checks')} dir="ltr">
              {s.known} / {s.total}
            </bdi>
          </button>
        );
      })}
    </div>
  );
}

function AddressChange({ e, l, admin, closed, busy, act, post, time }) {
  const [confirm, ask] = useState(false);
  const [copy, status] = useState('');
  return (
    <div className="z-stack">
      <div className="z-toolbar">
        <strong>
          {l('כתובת קודמת', 'Previous IP')} · <bdi>{e.old_ip}</bdi>
        </strong>
        <strong>
          {l('כתובת חדשה', 'New IP')} · <bdi>{e.new_ip}</bdi>
        </strong>
        <small dir="ltr">MAC · {e.mac}</small>
      </div>
      {!closed && e.move_state && <small>
        {moveLabel(e.move_state,l)}
        {!!e.observations && !['unseen','conflict'].includes(e.move_state) && <> · {e.observations} {l('תצפיות','observations')}</>}
        {!!e.last_seen && <> · {l('התאמה אחרונה','Last match')} <bdi>{time(e.last_seen)}</bdi></>}
      </small>}
      {!closed && e.move_state!=='conflict' && (
        <div className="z-toolbar">
          <button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText('MAC: ' + e.mac + '\nIP: ' + e.new_ip);
                status(l('הפרטים הועתקו', 'Copied'));
              } catch {
                status(l('העתיקו ידנית את כתובת ה־MAC והכתובת החדשה', 'Copy the MAC and new IP manually'));
              }
            }}
          >
            {l('העתקת פרטים לקיבוע בנתב', 'Copy DHCP reservation details')}
          </button>
          {copy && <small role="status">{copy}</small>}
          {admin && !confirm && (
            <button onClick={() => ask(true)}>{l('עדכון כתובת הניטור', 'Update monitoring address')}</button>
          )}
          {admin && confirm && (
            <>
              <button
                className="z-primary"
                disabled={busy}
                onClick={() =>
                  act(
                    () => post('/engine/guard/' + e.id + '/move', {}),
                    l('כתובת הניטור עודכנה', 'Monitoring address updated')
                  )
                }
              >
                {l('אישור שינוי כתובת', 'Confirm address change')}
              </button>
              <button disabled={busy} onClick={() => ask(false)}>
                {l('ביטול', 'Cancel')}
              </button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Finding({ e, data, l, time, act, post, busy, openDevice, add, admin, closed, serviceCase }) {
  const [open, setOpen] = useState(serviceCase === e.id);
  const [note, setNote] = useState('');
  const [log, setLog] = useState([]);
  const [revision, refresh] = useState(0);
  useEffect(() => {
    if (!open) return;
    let gone = false;
    api('/engine/journal?eventid=guard-' + e.id)
      .then((v) => {
        if (!gone) setLog(v.entries || []);
      })
      .catch(() => {
        if (!gone) setLog(null);
      });
    return () => {
      gone = true;
    };
  }, [open, revision, e.id]);
  const [prefix, metric] = e.code.includes('.') ? e.code.split('.') : ['', e.code];
  const f = data.fields[metric];
  const title = serviceTitle(e.code, f ? l(...f.label) : metric, l);
  const device = data.devices.find((d) => d.id === e.host);
  const change = async (action) => {
    if (
      await act(
        () => post('/engine/guard/' + e.id + '/acknowledge', { action, note: note.trim() }),
        l('הטיפול עודכן', 'Incident updated')
      )
    ) {
      setNote('');
      refresh((n) => n + 1);
    }
  };
  return (
    <article className={'g-case ' + (closed ? 'g-closed' : e.severity >= 4 ? 'g-critical' : '')}>
      <button className="g-row" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="g-symbol">{closed ? <Check size={18} /> : <TriangleAlert size={18} />}</span>
        <span className="z-copy">
          <strong>{title}</strong>
          <small>
            <bdi>{e.name}</bdi> · {e.origin}
            {!closed && e.move_state && <> · {moveLabel(e.move_state,l)}</>}
            {!closed && e.symptom && <> · {l('מקושר לניתוק','Linked to outage')}</>}
          </small>
        </span>
        <span className="z-copy">
          <small>
            {closed
              ? l('הסתיים', 'Closed')
              : e.owner || (e.escalated ? l('בהסלמה', 'Escalated') : l('ממתין לטיפול', 'Unassigned'))}
          </small>
          <small>{time(e.closed || e.opened)}</small>
        </span>
        <ChevronDown size={16} />
      </button>
      {open && (
        <div className="g-expanded z-stack">
          <div className="z-toolbar">
            <small>
              {l('חומרה', 'Severity')} {e.severity}/5
            </small>
            {e.value != null && (
              <strong>
                <bdi dir="ltr">{reading(e.value, f, l)}</bdi>
              </strong>
            )}
            {e.baseline != null && (
              <small>
                {l('ערך רגיל', 'Baseline')} <bdi dir="ltr">{reading(e.baseline, f, l)}</bdi>
              </small>
            )}
            {e.limit != null && f?.unit !== 'bool' && (
              <small>
                {l('סף', 'Threshold')} <bdi dir="ltr">{reading(e.limit, f, l)}</bdi>
              </small>
            )}
            {device && <button onClick={() => openDevice(device)}>{l('כרטיס התקן', 'Open device')}</button>}
            {e.code === 'new_device' && admin && (
              <button onClick={() => add('discovery')}>{l('לגילוי', 'Review discovery')}</button>
            )}
          </div>
          <p>
            {prefix === 'missing'
              ? l('בדקו שהמקור מחובר וממשיך לדווח.', 'Verify the connection and reporting interval.')
              : f && l(...f.help)}
          </p>
          {e.code === 'ip_changed' && <AddressChange {...{ e, l, admin, closed, busy, act, post, time }} />}
          {prefix === 'anomaly' && (
            <small>
              {l(
                'שתי מדידות רצופות עברו את הסף. נדרשת בדיקה לפני סיווג האירוע.',
                'Two successive values exceeded the threshold. Verify the cause before classification.'
              )}
            </small>
          )}
          {log === null && <small>{l('היומן לא זמין', 'Journal unavailable')}</small>}
          {log
            ?.filter((r) => r.action === 'note')
            .map((r, i) => (
              <small key={i}>
                <bdi>{r.actor}</bdi> · {time(r.stamp)} · {r.detail}
              </small>
            ))}
          {!closed && (
            <>
              <input
                aria-label={l('הערת טיפול', 'Operator note')}
                placeholder={l('הערה למשמרת הבאה', 'Shift note')}
                value={note}
                maxLength={500}
                onChange={(ev) => setNote(ev.target.value)}
              />
              <div className="z-toolbar">
                <button className="z-primary" disabled={busy} onClick={() => change('accept')}>
                  {e.owner ? l('העברה אליי', 'Take over') : l('קבל לטיפול', 'Accept incident')}
                </button>
                <button disabled={busy || !note.trim()} onClick={() => change('note')}>
                  {l('שמירת הערה', 'Save note')}
                </button>
                {f?.rule === 'event' && (
                  <button disabled={busy || !note.trim()} onClick={() => change('close')}>
                    {l('סגירה עם הסבר', 'Close with note')}
                  </button>
                )}
              </div>
              <small>
                {f?.rule === 'event'
                  ? l('לסיום בדיקה יש לתעד מסקנה.', 'Document the outcome to close.')
                  : l('ייסגר אוטומטית במדידה תקינה מהמקור.', 'Closes on a healthy reading from the source.')}
              </small>
            </>
          )}
        </div>
      )}
    </article>
  );
}

function Cases(props) {
  const { data, l } = props;
  const [closed, toggle] = useState(false);
  const [q, set] = useState(props.showMoves ? l('שינוי כתובת IP', 'IP address changed') : '');
  const [includeLinked, showLinked] = useState(false);
  const [moveFilter, filterMoves] = useState('');
  const linkedCount = data.findings.filter(e=>e.symptom).length;
  const moves = data.findings.filter(e=>e.code==='ip_changed' && e.move_state);
  const [page, go] = useState(1);
  const rows = (closed ? data.closed : data.findings).filter((e) =>
    props.serviceCase
      ? e.id === props.serviceCase
      : (closed || ((!e.symptom || includeLinked) && (!moveFilter || e.move_state===moveFilter))) && [
          e.name,
          e.old_ip, e.new_ip, e.mac,
          e.origin,
          e.owner,
          e.code,
          serviceTitle(e.code, '', l),
          ...(data.fields[e.code.split('.').at(-1)]?.label || []),
        ]
          .join(' ')
          .toLowerCase()
          .includes(q.trim().toLowerCase())
  );
  const size = 6;
  const current = Math.min(page, Math.max(1, Math.ceil(rows.length / size)));
  return (
    <>
      {props.serviceCase ? (
        <div className="z-between">
          <button onClick={props.clearServiceCase}>{l('חזרה לכל האירועים', 'All service cases')}</button>
          {!rows.length && <small>{l('האירוע כבר אינו בתור הפתוח', 'This case is no longer open')}</small>}
        </div>
      ) : (
        <div className="z-between">
          <input
            type="search"
            aria-label={l('חיפוש אירוע', 'Find incident')}
            placeholder={l('התקן, סוג או מטפל', 'Device, issue or owner')}
            value={q}
            onChange={(ev) => {
              set(ev.target.value);
              go(1);
            }}
          />
          <button
            onClick={() => {
              toggle(!closed);
              go(1);
            }}
          >
            {closed ? l('אירועים פתוחים', 'Open cases') : l('היסטוריה', 'History')}
          </button>
        </div>
      )}
      {!props.serviceCase && !closed && <div className="z-linked">
        {moves.length>0 && <select aria-label={l('אימות שינויי כתובת','IP verification')} value={moveFilter}
          onChange={e=>{filterMoves(e.target.value);go(1);}}>
          <option value="">{l('כל מצבי האימות','All verification states')}</option>
          {['verified','seen','learned','conflict','unseen'].map(state=>{
            const count=moves.filter(e=>e.move_state===state).length;
            return count>0 && <option key={state} value={state}>{moveLabel(state,l)} · {count}</option>;
          })}
        </select>}
        {linkedCount>0 && !moveFilter && !props.showMoves && <button aria-pressed={includeLinked}
          onClick={()=>{showLinked(!includeLinked);go(1);}}>
          {includeLinked ? l('הסתרת מדדים מקושרים','Hide linked readings') : l('הצגת מדדים מקושרים','Show linked readings')} · {linkedCount}
        </button>}
      </div>}
      <div className="g-list">
        {rows.slice((current - 1) * size, current * size).map((e) => (
          <Finding key={e.id} {...props} e={e} closed={closed} />
        ))}
        {!rows.length && !props.serviceCase && (
          <div className="z-empty">
            <ListChecks />
            {q
              ? l('אין התאמות', 'No matches')
              : closed
                ? l('אין אירועים סגורים', 'No closed cases')
                : l('אין כרגע אירועים פתוחים במקורות המדווחים', 'No open cases from reporting sources')}
          </div>
        )}
      </div>
      {closed && <small>{l('מוצגים עד 100 האירועים האחרונים שנסגרו.', 'Up to 100 recently closed cases.')}</small>}
      <Pager page={current} total={rows.length} size={size} l={l} onChange={go} />
    </>
  );
}

function Trend({ host, metric, l, field }) {
  const [history, error] = useData('/engine/guard/history/' + host + '/' + metric, 0);
  if (error || !history?.points?.length)
    return (
      <small>
        {error ? l('המדידות אינן זמינות', 'Readings unavailable') : l('אין היסטוריה עדיין', 'No history yet')}
      </small>
    );
  const values = history.points.map((p) => p[1]),
    hi = Math.max(...values),
    lo = Math.min(...values);
  const last = history.points.at(-1)[0],
    start = history.points[0][0];
  const x = (t) => 4 + (392 * (t - start)) / Math.max(3600, last - start);
  const y = (v) => (hi === lo ? 32 : 55 - (46 * (v - lo)) / (hi - lo));
  return (
    <div className="g-trend" dir="ltr">
      <svg viewBox="0 0 400 64" role="img" aria-label={l('ממוצעים לשעה', 'Hourly means')}>
        <path
          d={history.points
            .map(([t, v], i, p) => (i && t - p[i - 1][0] === 3600 ? 'L' : 'M') + x(t) + ' ' + y(v))
            .join(' ')}
          stroke="currentColor"
          fill="none"
          strokeWidth="1.6"
        />
        {history.points.map(([t, v]) => (
          <circle key={t} cx={x(t)} cy={y(v)} r={values.length > 80 ? 1 : 2} fill="currentColor">
            <title>
              {new Date(t * 1000).toLocaleString()} · {reading(v, field, l)}
            </title>
          </circle>
        ))}
      </svg>
      <small>
        {new Date(start * 1000).toLocaleDateString()} – {new Date(last * 1000).toLocaleDateString()} · {fmt(lo)} –{' '}
        {reading(hi, field, l)}
      </small>
    </div>
  );
}

function SwitchPorts({ports, l, capacity, measured}) {
  const [page, go] = useState(1);
  const [selected, choose] = useState('');
  const [issues, filter] = useState(false);
  const problem = p => (p.required && !p.up) || p.errors>0 || [4,6].includes(p.poe_state);
  const total = measured ?? (ports.every(p=>p.watts!=null) ? ports.reduce((s,p)=>s+p.watts,0) : null);
  const power = [null, l('כבוי','Disabled'), l('מחפש','Searching'), l('מספק מתח','Delivering power'),
    l('תקלה','Fault'), l('מצב בדיקה','Test'), l('תקלה אחרת','Other fault')];
  const rows = issues ? ports.filter(problem) : ports;
  const current = Math.min(page, Math.max(1, Math.ceil(rows.length/16)));
  const visible = rows.slice((current-1)*16,current*16);
  const port = visible.find(p=>p.port===selected) || visible.find(problem) || visible[0];
  return <section className="z-stack g-port-panel">
    <div className="z-between">
      <strong>{l('פורטים','Ports')} · <bdi>{ports.filter(p=>p.up).length}/{ports.length}</bdi>
        {total!=null && <> · <bdi>{fmt(total)} W</bdi></>}
        {capacity!=null && <> · {l('תקציב','Budget')} <bdi>{fmt(capacity)} W</bdi></>}</strong>
      <button aria-pressed={issues} onClick={()=>{filter(!issues);go(1);}}>{l('חריגים','Issues')} · {ports.filter(problem).length}</button>
    </div>
    <div className="g-port-grid">
      {visible.map(p=><button key={p.port} aria-pressed={p===port} onClick={()=>choose(p.port)}
        className={problem(p)?'z-offline':p.up?'z-online':'z-unknown'} title={p.port+' · '+(p.up?'UP':'DOWN')}>
        <bdi>{p.port}</bdi><i/>
      </button>)}
    </div>
    {port && <div className="z-copy">
      <small><bdi>{port.port} · {port.up?'UP':'DOWN'}</bdi>
        {port.alias && <> · <bdi>{port.alias}</bdi></>}
        {port.peer && <> · LLDP <bdi>{port.peer}</bdi></>}
        {port.required && l(' · נדרש',' · Required')}</small>
      <small>{port.speed_bps!=null && <><bdi>{fmt(port.speed_bps)} bps</bdi> · </>}
        {l('שגיאות לדקה','Errors/min')} {fmt(port.errors)}
        {port.poe_state && <> · PoE {power[port.poe_state]}</>}
        {port.watts!=null && <> · <bdi>{fmt(port.watts)} W</bdi></>}</small>
      {port.in_bps!=null && <small dir="ltr">↓ {fmt(port.in_bps)} bps · ↑ {fmt(port.out_bps)} bps {port.load!=null && '· '+port.load+'%'}</small>}
    </div>}
    <Pager l={l} page={current} size={16} total={rows.length} onChange={go}/>
  </section>;
}

function Checks({ d, l, data, time, keys, admin, post, busy, act, compact = false }) {
  const [metric, pick] = useState('');
  const [kind, choose] = useState(d.kind);
  const [showMissing, toggleMissing] = useState(false);
  const fields = keys || Object.keys(d.checks);
  const present = fields.filter(
    (k) => d.checks[k]?.value != null || d.checks[k]?.stamp || d.checks[k]?.passed === false
  );
  const missing = fields.length - present.length;
  const unknownPorts = d.ports?.length ? (d.required_ports || []).filter(name=>!d.ports.some(p=>p.port===name)) : [];
  return (
    <div className="z-stack">
      {compact && missing > 0 && (
        <button aria-expanded={showMissing} onClick={() => toggleMissing(!showMissing)}>
          {showMissing
            ? l('הסתר מדדים ללא נתונים', 'Hide unreported metrics')
            : l('מדדים ללא דיווח', 'Unreported metrics') + ' · ' + missing}
        </button>
      )}
      <div className="g-readings">
        {(compact && !showMissing ? present : fields).map((key) => {
          const check = d.checks[key],
            f = data.fields[key];
          if (!f || !check) return null;
          return (
            <button
              key={key}
              className={check.passed === false ? 'g-fail' : ''}
              aria-pressed={metric === key}
              onClick={() => pick(metric === key ? '' : key)}
            >
              <small>{l(...f.label)}</small>
              <strong>
                <bdi>{reading(check.value, f, l)}</bdi>
              </strong>
              {f.unit==='%' && check.value!=null && <meter min="0" max="100" value={check.value} aria-label={l(...f.label)}/>}
              {check.deviations>=2 && <small>{l('חריגה מהרגיל','Above baseline')}</small>}
              <small>
                {check.value == null
                  ? check.stamp
                    ? l('דיווח ישן', 'Stale')
                    : l('אין דיווח', 'No report')
                  : check.origin}
              </small>
            </button>
          );
        })}
      </div>
      {metric && d.checks[metric] && (
        <div className="z-copy">
          <strong>{l(...data.fields[metric].label)}</strong>
          {!d.checks[metric].stamp && <small>{['camera','recorder'].includes(d.kind)?
            l('חברו מקור VMS, חיישן Home Assistant או מדד SNMP תואם.','Connect a VMS, Home Assistant sensor or compatible SNMP item.'):
            l('חברו מקור בחיבור מקורות או בחרו מדד SNMP בכרטיס ההתקן.','Connect a reporting source or choose an SNMP item on the device card.')}</small>}
          <small>{l(...data.fields[metric].help)}</small>
          <small>
            {l('דיווח אחרון', 'Last report')} · {time(d.checks[metric].stamp)}
          </small>
          {d.checks[metric].days != null && (
            <small>
              {l('למידה לפי ממוצעים יומיים', 'Learning from daily means')} · {d.checks[metric].days} / 14{' '}
              {l('ימים נדרשים בחלון של 30 יום', 'days required in a 30-day window')}
            </small>
          )}
          {d.checks[metric].stamp > 0 && <Trend host={d.id} metric={metric} {...{ l }} field={data.fields[metric]} />}
        </div>
      )}
      {d.ports?.length > 0 && <SwitchPorts ports={d.ports} capacity={d.poe_capacity} measured={d.checks?.poe_w?.value} l={l}/>}
      {unknownPorts.length > 0 && <small className="z-warning">
        {l('פורטים נדרשים שלא נמצאו','Required ports not found')} · <bdi>{unknownPorts.join(', ')}</bdi>
      </small>}
      {d.radios?.length > 0 && <section className="z-stack g-port-panel">
        <strong>{l('רדיו אלחוטי','Wireless radios')}</strong>
        {d.radios.map(r=><div className="z-between" key={r.radio}>
          <bdi>{r.band ? r.band+' GHz' : l('רדיו','Radio')+' '+r.radio}</bdi>
          <small>{l('ערוץ','Channel')} <bdi>{r.channel || '—'}</bdi></small>
          <small>{l('לקוחות','Clients')} {r.clients ?? '—'}</small>
          <small>{l('ניצול ערוץ','Channel utilization')} <bdi>{r.load==null?'—':r.load+'%'}</bdi></small>
        </div>)}
      </section>}
      {d.firmware && (
        <small>
          {l('קושחה מדווחת על ידי המתקין', 'Installer supplied firmware')} · <bdi>{d.firmware}</bdi>
        </small>
      )}
      {admin && (
        <details>
          <summary>{l('התאמת סוג וספי התראה', 'Profile and thresholds')}</summary>
          <form
            key={d.id + kind}
            onSubmit={(ev) => {
              ev.preventDefault();
              const form = new FormData(ev.currentTarget);
              const limits = {};
              for (const [key, v] of form) if (data.fields[key] && v !== '') limits[key] = Number(v);
              const required = form.get('required_ports')?.split(',').map(v=>v.trim()).filter(Boolean);
              act(
                () => post('/engine/guard/profile/' + d.id, { kind, firmware: form.get('firmware'), limits,
                  ...(required ? {required_ports: required} : {}) }),
                l('הפרופיל נשמר', 'Profile saved')
              );
            }}
          >
            <label>
              {l('פרופיל ניטור', 'Monitoring profile')}
              <select value={kind} onChange={(ev) => choose(ev.target.value)}>
                {Object.keys(data.profiles).map((k) => (
                  <option value={k} key={k}>
                    {names(l, k)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {l('גרסת קושחה', 'Firmware version')}
              <input dir="ltr" name="firmware" defaultValue={d.firmware || ''} maxLength={80} />
            </label>
            {kind==='switch' && <label>
              {l('פורטים נדרשים ב־SNMP המקומי', 'Required local SNMP ports')}
              <input name="required_ports" dir="ltr" defaultValue={(d.required_ports||[]).join(', ')}
                placeholder={d.ports?.slice(0,3).map(p=>p.port).join(', ') || '1, 2, 8'}/>
              <small>{l('שמות מדויקים מופרדים בפסיקים. התרעה תופעל רק על פורט שנבחר ונמדד כמנותק.',
                'Enter exact names separated by commas. Only selected ports measured down trigger alerts.')}</small>
            </label>}
            <small>
              {l(
                'שדה ריק משתמש בברירת המחדל. ספים נבדקים בדיווח הבא.',
                'Leave blank for defaults. Thresholds apply on the next reading.'
              )}
            </small>
            <div className="z-pair">
              {[
                ...new Set([
                  ...(data.profiles[kind] || []),
                  ...Object.keys(d.checks).filter((k) => d.checks[k].stamp),
                ]),
              ]
                .filter((k) => data.fields[k]?.unit !== 'bool')
                .map((k) => {
                  const f = data.fields[k];
                  return (
                    <label key={k}>
                      {l(...f.label)} · {f.rule === 'min' ? l('מינימום', 'Min') : l('מקסימום', 'Max')} {f.unit}
                      <input
                        name={k}
                        dir="ltr"
                        type="number"
                        step="any"
                        defaultValue={d.limits?.[k] ?? ''}
                        placeholder={String(f.limit ?? '—')}
                      />
                    </label>
                  );
                })}
            </div>
            <button disabled={busy} className="z-primary">
              {l('שמירת פרופיל', 'Save profile')}
            </button>
          </form>
        </details>
      )}
    </div>
  );
}

export function DeviceServices({ device, ...props }) {
  const { l, reload, stale } = props;
  const [data, error] = useData('/engine/guard?host=' + device.id, reload);
  const d = data?.devices?.[0];
  return (
    <div className="z-stack">
      <h3>{l('מצב שירותים ואבטחה', 'Services and security')}</h3>
      {error || stale || data?.stale ? (
        <small>{l('הדיווח אינו עדכני', 'Measurements unavailable')}</small>
      ) : d ? (
        <><VideoStatus status={d.video_status} l={l}/><Checks compact {...props} d={d} data={data} /></>
      ) : (
        <small>{l('טוען…', 'Loading…')}</small>
      )}
    </div>
  );
}

function VideoStatus({ status, l }) {
  if (!status) return null;
  const names={stream:l('שידור','Stream'), recording:l('הקלטה','Recording'), storage:l('דיסקים','Disks'), channels:l('ערוצים','Channels')};
  const labels={ok:l('תקין','OK'),failed:l('תקלה','Fault'),unknown:l('אין דיווח','No data'),stale:l('דיווח ישן','Stale')};
  return <span className="g-video-state">
    {Object.entries(status).map(([k,state])=>
      <small key={k} data-state={state}>{names[k]} · {labels[state]}</small>
    )}
  </span>;
}

function Services({ scope, ...props }) {
  const { l, data, openDevice } = props;
  const [query, set] = useState('');
  const [selected, pick] = useState('');
  const [kind, filterKind] = useState('');
  const [page, go] = useState(1);
  const checks = (d) =>
    Object.keys(d.checks).filter((k) =>
      scope === 'policy'
        ? ['policy_ok', 'supported', 'patch_ok', 'kev'].includes(k)
        : scope === 'video' || scope === 'home'
          ? data.profiles[d.kind].includes(k)
          : true
    );
  const rows = data.devices.filter(
    (d) =>
      (!kind || d.kind===kind) &&
      (scope !== 'video' || ['camera', 'recorder'].includes(d.kind)) &&
      (scope !== 'home' || d.kind === 'iot') &&
      [d.name, d.ip, names(l, d.kind)].join(' ').toLowerCase().includes(query.toLowerCase())
  );
  const size = 6;
  const current = Math.min(page, Math.max(1, Math.ceil(rows.length / size)));
  return (
    <>
      <div className="z-line-tools">
      <select aria-label={l('סוג ציוד','Equipment type')} value={kind} onChange={e=>{filterKind(e.target.value);go(1);pick('');}}>
        <option value="">{l('כל הסוגים','All types')}</option>
        {[...new Set(data.devices.map(d=>d.kind))].filter(k=>scope==='video'?['camera','recorder'].includes(k):scope!=='home'||k==='iot')
          .map(k=><option key={k} value={k}>{names(l,k)}</option>)}
      </select>
      <input
        type="search"
        value={query}
        placeholder={l('שם, כתובת או סוג ציוד', 'Name, IP or device type')}
        aria-label={l('חיפוש שירות', 'Search services')}
        onChange={(e) => {
          set(e.target.value);
          go(1);
        }}
      />
      </div>
      <div className="g-list g-services">
        {rows.slice((current - 1) * size, current * size).map((d) => {
          const keys = checks(d),
            known = keys.filter((k) => d.checks[k].value != null).length;
          const fail = scope === 'network' ? d.network === false : keys.some((k) => d.checks[k].passed === false);
          const expanded = selected === d.id;
          return (
            <article key={d.id}>
              <button className="g-row" aria-expanded={expanded} onClick={() => pick(expanded ? '' : d.id)}>
                <span className={'g-symbol ' + (fail ? 'g-fail' : '')}>
                  {fail ? <TriangleAlert size={17} /> : <Activity size={17} />}
                </span>
                <span className="z-copy">
                  <strong dir="auto">{d.name}</strong>
                  <small>
                    <bdi>{d.ip}</bdi> · {names(l, d.kind)}
                  </small>
                  {scope==='video' && <VideoStatus status={d.video_status} l={l}/>}
                </span>
                <small>
                  {scope === 'network' ? (
                    d.network == null ? (
                      '—'
                    ) : d.network ? (
                      l('זמין', 'Online')
                    ) : (
                      l('מנותק', 'Offline')
                    )
                  ) : (
                    <bdi dir="ltr">
                      {known} / {keys.length}
                    </bdi>
                  )}
                </small>
                <ChevronDown size={16} />
              </button>
              {expanded && (
                <div className="g-expanded z-stack">
                  <Checks {...props} d={d} keys={keys} />
                  <button onClick={() => openDevice(d)}>{l('כרטיס התקן', 'Open device')}</button>
                </div>
              )}
            </article>
          );
        })}
        {!rows.length && (
          <p className="z-empty">
            {l(
              'אין התקנים תואמים. ניתן לעדכן פרופיל בכרטיס התקן.',
              'No matching devices. Assign a profile on a device card.'
            )}
          </p>
        )}
      </div>
      <Pager page={current} size={size} total={rows.length} onChange={n=>{go(n);pick('');}} l={l} />
    </>
  );
}

function Sites({ data, l, time, days, setDays }) {
  const download = () => {
    const csv = [
      ['Customer', 'Site', 'Days', 'Measured availability %', 'Coverage %', 'Target %', 'Last report UTC', 'Stale'],
      ...data.sites.map((s) => [
        s.customer,
        s.label,
        days,
        s.availability ?? '',
        s.coverage,
        s.target,
        s.updated ? new Date(s.updated * 1000).toISOString() : '',
        s.late,
      ]),
    ];
    const text = csv
      .map((row) =>
        row
          .map(
            (v) =>
              '"' +
              String(v)
                .replace(/^\s*[=+@-]/, "'$&")
                .replaceAll('"', '""') +
              '"'
          )
          .join(',')
      )
      .join('\r\n');
    const url = URL.createObjectURL(new Blob(['\uFEFF' + text], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.download = 'HOMEii-sites-' + days + '.csv';
    a.href = url;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  return (
    <>
      <div className="z-between">
        <Switcher
          l={l}
          label={l('תקופה', 'Period')}
          items={[1, 7, 30].map((n) => [n, n + ' ' + l('ימים', 'days')])}
          value={days}
          onChange={setDays}
        />
        <button disabled={!data.sites.length} onClick={download}>
          {l('ייצוא דוח', 'Export report')} · CSV
        </button>
      </div>
      <p>
        {l(
          'הזמינות מחושבת לפי הדיווחים שהתקבלו. כיסוי חלקי אינו אישור עמידה ביעד.',
          'Availability uses reported samples. Partial coverage cannot certify SLA compliance.'
        )}
      </p>
      {!data.sites.length && (
        <div className="z-empty">
          {l(
            'אין אתרים מקושרים לחשבון. המתקין יכול לצרף אתר בחיבורים.',
            'No sites linked to your account. An installer can pair a site in Connections.'
          )}
        </div>
      )}
      {data.sites.map((s) => (
        <article className="z-section z-stack" key={s.id}>
          <div className="z-between">
            <strong>{[s.customer, s.label].filter(Boolean).join(' · ')}</strong>
            <span className={s.late ? 'z-late' : ''}>
              {s.late ? l('אין דיווח עדכני', 'No current report') : time(s.updated)}
            </span>
          </div>
          <div className="g-readings">
            {[
              [l('זמינות נמדדת', 'Measured uptime'), s.availability],
              [l('יעד', 'Target'), s.target],
              [l('כיסוי', 'Coverage'), s.coverage],
              [l('אירועים', 'Issues'), s.late ? null : s.issues],
            ].map(([k, v], i) => (
              <div key={k}>
                <small>{k}</small>
                <strong>{v == null ? '—' : v + (i < 3 ? '%' : '')}</strong>
              </div>
            ))}
          </div>
          {s.availability != null && s.availability < s.target && (
            <small className="z-late">
              {l('הזמינות הנמדדת נמוכה מהיעד', 'Measured availability is below target')}
            </small>
          )}
          <small>
            {l('דיווח אחרון', 'Last report')} · {time(s.updated)} · {s.online ?? '—'} / {s.total ?? '—'}{' '}
            {l('זמינים', 'online')}
          </small>
        </article>
      ))}
    </>
  );
}

export default function GuardCenter(props) {
  const { l, admin, canAcknowledge, reload, stale } = props;
  const [section, show] = useState(canAcknowledge ? 'queue' : 'services');
  const tab = canAcknowledge && props.serviceCase ? 'queue' : section;
  const [scope, select] = useState('');
  const [days, setDays] = useState(30);
  const [data, error] = useData('/engine/guard' + (days === 30 ? '' : '?days=' + days), reload);
  const sections = [
    ...(canAcknowledge ? [['queue', l('לטיפול', 'Queue'), ListChecks]] : []),
    ['services', l('שירותים', 'Services'), Activity],
    ['sites', l('אתרים', 'Sites'), Building2],
    ...(admin ? [['sources', l('חיבור מקורות', 'Connect sources'), Settings2]] : []),
  ];
  if (!data?.scores)
    return (
      <div className="z-empty" role="status">
        {error ? l('טעינת המרכז נכשלה', 'Could not load service status') : l('טוען…', 'Loading…')}
      </div>
    );
  const outdated = stale || error || data.stale;
  return (
    <section className="g-center z-stack">
      <div className="z-between">
        <h1>{l('אבטחה ושירותים', 'Security & services')}</h1>
        <small>
          {l('עדכון אחרון', 'Last update')} · {props.time(data.updated)}
        </small>
      </div>
      {outdated ? (
        <div className="z-warning" role="alert">
          {l('אין נתונים עדכניים. ציוני האתר הושהו.', 'Site scores suspended because data is stale.')}
        </div>
      ) : (
        <>
          <Scores
            {...{ data, l }}
            selection={scope}
            canAcknowledge={canAcknowledge}
            onSelect={(key) => {
              select(key === scope ? '' : key);
              show('services');
            }}
          />
          <small className="g-help">
            {l(
              'הציון מתייחס לבדיקות שדיווחו בלבד. המספרים מציגים כיסוי. בחרו מדד לפירוט.',
              'Scores use reported checks only. Counts show coverage. Select a score for details.'
            )}
          </small>
        </>
      )}
      <div className="g-tabs">
        <Switcher
          label={l('תצוגת אבטחה', 'Security view')}
          items={sections}
          value={tab}
          onChange={(key) => {
            props.clearServiceCase?.();
            select('');
            show(key);
          }}
        />
      </div>
      {tab === 'queue' && canAcknowledge && <Cases key={props.serviceCase || 'queue'} {...props} data={data}
        clearServiceCase={()=>{show('queue');props.clearServiceCase?.();}} />}
      {tab === 'services' && !outdated && <Services key={scope} {...props} scope={scope} data={data} />}
      {tab === 'sites' && !error && <Sites {...props} {...{ data, days, setDays }} />}
      {tab === 'sources' && admin && <Connections {...props} data={data} />}
    </section>
  );
}
