import { useEffect, useState } from 'react';
import { BellRing, Clock3, MessageSquareText } from 'lucide-react';
import { api } from './api';
import { Pager } from './NetworkViews';

function duration(seconds, l) {
  const minutes = Math.max(0, Math.floor(seconds / 60));
  return minutes < 1
    ? l('פחות מדקה', '< 1 min')
    : (minutes >= 60 ? Math.floor(minutes / 60) + l(' ש׳ ', ' h ') : '') + (minutes % 60) + l(' דק׳', ' min');
}

export function IncidentRules({ l, post, act, busy, groups=[] }) {
  const [form, setForm] = useState(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    api('/engine/rules')
      .then(setForm)
      .catch(() => setError(true));
  }, []);
  if (error) return <p role="alert">{l('טעינת ההגדרות נכשלה', 'Could not load rules')}</p>;
  if (!form) return null;
  const priorities = form.priorities || [];
  const update = (i, value) => setForm({...form, priorities:priorities.map((r,j)=>i===j?{...r,...value}:r)});
  return (
    <section className="z-section z-stack">
      <h2>
        <BellRing size={17} /> {l('התראות והסלמה', 'Incident policy')}
      </h2>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          act(() => post('/engine/rules', form), l('כללי ההתראה נשמרו', 'Alert policy saved'));
        }}
      >
        <div className="z-pair">
          <label>
            {l('חומרה מינימלית', 'Minimum severity')}
            <select value={form.severity} onChange={(e) => setForm({ ...form, severity: Number(e.target.value) })}>
              {[
                l('הכול', 'All'),
                l('מידע', 'Information'),
                l('אזהרה', 'Warning'),
                l('בינונית', 'Average'),
                l('גבוהה', 'High'),
                l('קריטית', 'Disaster'),
              ].map((t, i) => (
                <option key={i} value={i}>
                  {t}
                </option>
              ))}
            </select>
          </label>
          <label>
            {l('דקות ללא מענה עד להסלמה', 'Minutes before escalation')}
            <input
              required
              min="1"
              max="1440"
              type="number"
              value={form.minutes || ''}
              onChange={(e) => setForm({ ...form, minutes: Number(e.target.value) })}
            />
          </label>
        </div>
        <label className="z-checkbox">
          <input type="checkbox" checked={!!form.follow_ip}
            onChange={(e) => setForm({ ...form, follow_ip: e.target.checked })} />
          {l('המשך ניטור אוטומטי בשינוי IP', 'Follow IP changes automatically')}
        </label>
        <small>{l('לשינויים חדשים בלבד, אחרי אימות כתובת MAC רשומה וייחודית. שינויים יופיעו בסרגל העליון ובהיסטוריית הכתובות.',
          'New changes only, after verifying a unique registered MAC. Updates appear in the header and address history.')}</small>
        <label className="z-checkbox">
          <input
            type="checkbox"
            checked={!!form.enabled}
            onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
          />
          {l('התראות ברקע ב־Home Assistant', 'Background alerts in Home Assistant')}
        </label>
        {form.enabled && (
          <small>
            {l(
              'נדרשת אינטגרציית HOMEii מעודכנת ומחוברת. אירועי homeii_incident זמינים גם לאוטומציות.',
              'Requires the updated HOMEii integration. Automations can listen for homeii_incident.'
            )}
          </small>
        )}
        <label className="z-checkbox">
          <input
            type="checkbox"
            checked={!!form.recovery}
            onChange={(e) => setForm({ ...form, recovery: e.target.checked })}
          />
          {l('התראה כשהתקלה נפתרה', 'Notify on recovery')}
        </label>
        <details>
          <summary>{l('תעדוף תקלות רשת','Network alert priorities')} · {priorities.length}</summary>
          <small>{l('העלאת חומרה לפי קטגוריה, תגית או חשיבות לפני סינון התראות.','Raise severity by category, tag or critical status before filtering notifications.')}</small>
          {priorities.map((r,i)=><div className="z-rule" key={i}>
            <select aria-label={l('קטגוריה','Category')} value={r.group} onChange={e=>update(i,{group:e.target.value})}>
              <option value="">{l('כל הקטגוריות','All categories')}</option>
              {[...new Set([...groups.map(g=>g.name),r.group])].filter(Boolean).map(g=><option key={g}>{g}</option>)}
            </select>
            <input placeholder={l('תגית','Tag')} maxLength={255} value={r.tag} onChange={e=>update(i,{tag:e.target.value})}/>
            <label className="z-checkbox"><input type="checkbox" checked={r.critical} onChange={e=>update(i,{critical:e.target.checked})}/>{l('קריטיים בלבד','Critical only')}</label>
            <select aria-label={l('חומרה','Severity')} value={r.severity} onChange={e=>update(i,{severity:Number(e.target.value)})}>
              {[0,1,2,3,4,5].map(n=><option key={n} value={n}>{l('חומרה','Severity')} {n}</option>)}
            </select>
            <button type="button" onClick={()=>setForm({...form,priorities:priorities.filter((_,j)=>i!==j)})}>{l('הסרה','Remove')}</button>
          </div>)}
          <button disabled={priorities.length>=50} type="button" onClick={()=>setForm({...form,priorities:[...priorities,{group:'',tag:'',critical:true,severity:4}]})}>{l('הוספת כלל','Add priority rule')}</button>
        </details>
        <button disabled={busy}>{l('שמירת כללים', 'Save rules')}</button>
      </form>
    </section>
  );
}

export function ShiftSummary({ events, l, stale, truncated, onFilter }) {
  const [open, toggle] = useState(false);
  const [report, set] = useState(null);
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    set(null);
    api('/engine/service-metrics')
      .then((result) => {
        if (!cancelled) set(result);
      })
      .catch(() => {
        if (!cancelled) set(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);
  const active = events.filter((e) => !e.suppressed && !e.related_to);
  const unattended = active.filter((e) => !e.owner).length;
  const late = active.filter((e) => e.escalated && !e.acknowledged).length;
  const measured = (value, n) => (n && Number.isFinite(value) ? duration(value, l) + ' · ' + n : '—');
  return (
    <details className="z-section" onToggle={(e) => toggle(e.currentTarget.open)}>
      <summary>
        {l('העברת משמרת', 'Shift handover')}
        {!stale &&
          !truncated &&
          ' · ' + unattended + ' ' + l('ללא אחראי', 'unassigned') + ' · ' + late + ' ' + l('בהסלמה', 'escalated')}
      </summary>
      <div className="z-stack">
        {stale || truncated ? (
          <small>{l('תמונת התקלות חלקית או לא עדכנית', 'Partial or outdated incident data')}</small>
        ) : (
          <div className="z-linked">
            <button onClick={() => onFilter('unassigned')}>
              {l('ללא אחראי', 'Unassigned')} · {unattended}
            </button>
            <button onClick={() => onFilter('late')}>
              {l('ממתינות אחרי הסלמה', 'Escalated and waiting')} · {late}
            </button>
          </div>
        )}
        {report === false ? (
          <small role="alert">{l('מדדי הטיפול אינם זמינים', 'Service metrics unavailable')}</small>
        ) : (
          report && (
            <>
              <strong>
                {l('תקלות רשת שנפתחו בשבעת הימים האחרונים', 'Network incidents opened in the last seven days')} ·{' '}
                {report.total}
              </strong>
              <div className="z-pair">
                <span>
                  {l('זמן ממוצע לקבלה', 'Mean time to acknowledge')}
                  <br />
                  <b>{measured(report.response, report.acknowledged)}</b>
                </span>
                <span>
                  {l('זמן ממוצע להתאוששות', 'Mean time to recover')}
                  <br />
                  <b>{measured(report.recovery, report.recovered)}</b>
                </span>
              </div>
              <small>
                {l(
                  'לצד כל ממוצע מוצג מספר המקרים שנמדדו. הסלמות',
                  'Each mean includes its sample count. Escalations'
                )}{' '}
                · {report.escalations}
              </small>
            </>
          )
        )}
      </div>
    </details>
  );
}

export function IncidentDetails({ event, canEdit, stale, busy, save, onDevice, l, time }) {
  const [open, setOpen] = useState(false);
  const [log, setLog] = useState(null);
  const [note, setNote] = useState('');
  const [owner, setOwner] = useState(event.owner || '');
  const [reload, setReload] = useState(0);
  const [error, setError] = useState(false);
  const history = Boolean(event.closed);
  useEffect(() => {
    if (!open || !canEdit) return;
    let cancelled = false;
    setError(false);
    api('/engine/journal?eventid=' + event.id)
      .then((r) => {
        if (!cancelled) setLog(r);
      })
      .catch(() => {
        if (!cancelled) setError(true);
      });
    return () => {
      cancelled = true;
    };
  }, [open, canEdit, event.id, reload, event.accepted, event.owner]);
  const names = {
    open: l('נפתחה', 'Opened'),
    accepted: l('התקבלה לטיפול', 'Accepted'),
    assigned: l('שיוך', 'Assigned'),
    note: l('הערה', 'Note'),
    recovered: l('נפתרה', 'Recovered'),
    escalate: l('הסלמה', 'Escalated'),
  };
  return (
    <>
      {!stale && !history && event.diagnosis && !event.possible_address && !event.identity_conflict && !event.related_to && (
        <small className="z-diagnosis">
          {event.diagnosis.location && <bdi>{event.diagnosis.location} · </bdi>}
          {event.uplink && !event.uplink.up
            ? l(
                'המתג זמין אך הפורט מדווח על ניתוק. בדקו את הכבל ואת הזנת החשמל.',
                'The switch responds but the port is down. Check the cable and power.'
              )
            : event.diagnosis.code === 'shared_path'
              ? l(
                  'בדקו קודם את החשמל והקישור של ההתקן המשותף. פער זמנים מרבי',
                  'Check power and uplink on the shared device first. Maximum time difference'
                ) +
                ' · ' +
                event.diagnosis.window +
                l(' שנ׳', ' s')
              : event.diagnosis.code === 'local_path'
                ? l(
                    'ההתקן שמעליו זמין. בדקו את החיבור המקומי ואת אספקת החשמל.',
                    'Upstream device online. Check the local link and power.'
                  )
                : l(
                    'בדקו אם כתובת ההתקן השתנתה ואת מצב הקישור לרשת.',
                    'Check for an address change and verify the network link.'
                  )}
          {event.diagnosis.parent && (
            <button disabled={busy} onClick={() => onDevice(event.diagnosis.parent)}>
              {event.diagnosis.parent_name}
            </button>
          )}
        </small>
      )}
      {event.impact?.length > 0 && (
        <details className="z-impact">
          <summary>
            {l('מקור משוער', 'Possible source')} · {event.impact.length} {l('התקנים מושפעים', 'affected devices')}
            {!!event.diagnosis?.critical_count &&
              ' · ' + event.diagnosis.critical_count + ' ' + l('קריטיים', 'critical')}
          </summary>
          <div className="z-linked">
            {event.impact.map((d) => (
              <button key={d.id} onClick={() => onDevice(d.id)}>
                {d.name}
                {d.critical && l(' · קריטי', ' · Critical')}
              </button>
            ))}
          </div>
        </details>
      )}
      {canEdit && (
        <div className="z-case">
          <button type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
            <MessageSquareText size={15} />
            {history ? l('יומן טיפול', 'Timeline') : l('שיוך ויומן טיפול', 'Assign and add notes')}
          </button>
          {open && (
            <div className="z-stack">
              {error && <small role="alert">{l('היומן אינו זמין', 'Journal unavailable')}</small>}
              {log && !history && (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await save(event.id, { ...(owner !== (event.owner || '') ? { owner } : {}), note })) {
                      setNote('');
                      setReload((n) => n + 1);
                    }
                  }}
                >
                  <label>
                    {l('אחראי', 'Assignee')}
                    <select disabled={busy} value={owner} onChange={(e) => setOwner(e.target.value)}>
                      <option value="">{l('ללא שיוך', 'Unassigned')}</option>
                      {[...new Set([...(log.people || []), event.owner].filter(Boolean))].map((name) => (
                        <option key={name}>{name}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    {l('הערה לצוות', 'Team note')}
                    <input value={note} maxLength={1000} onChange={(e) => setNote(e.target.value)} />
                  </label>
                  <button disabled={busy || stale || (!note.trim() && owner === (event.owner || ''))}>
                    {l('עדכון טיפול', 'Save handoff')}
                  </button>
                </form>
              )}
              {log?.entries?.map((item, i) => (
                <div key={i} className="z-log">
                  <small>
                    {time(item.stamp)} · {names[item.action]} {item.actor}
                  </small>
                  {['note', 'assigned'].includes(item.action) && (
                    <span dir="auto">{item.detail || l('ללא שיוך', 'Unassigned')}</span>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </>
  );
}

export function ClosedCases({ l, time }) {
  const [page, setPage] = useState(1);
  const [data, setData] = useState(null);
  useEffect(() => {
    let cancelled = false;
    api('/engine/journal?page=' + page)
      .then((r) => {
        if (!cancelled) setData(r);
      })
      .catch(() => {
        if (!cancelled) setData({ error: true });
      });
    return () => {
      cancelled = true;
    };
  }, [page]);
  if (!data) return <p>{l('טוען…', 'Loading…')}</p>;
  if (data.error) return <p role="alert">{l('היומן אינו זמין', 'Journal unavailable')}</p>;
  return (
    <section className="z-section z-stack">
      {!data.total && <p>{l('אין תקלות שנפתרו ביומן', 'No recovered incidents recorded yet')}</p>}
      {data.cases?.map((e) => (
        <article key={e.id}>
          <strong>{e.name}</strong>
          <small>
            {time(e.closed)} · {e.owner || l('ללא שיוך', 'Unassigned')}
          </small>
          <small>
            <Clock3 size={13} /> {l('משך התקלה', 'Duration')} {duration(e.closed - e.opened, l)}{' '}
            {e.accepted && ' · ' + l('עד לקבלה ', 'Time to acknowledge ') + duration(e.accepted - e.opened, l)}
          </small>
          <IncidentDetails event={e} canEdit {...{ l, time }} />
        </article>
      ))}
      <Pager {...{ l, page }} total={data.total} size={20} onChange={setPage} />
    </section>
  );
}
