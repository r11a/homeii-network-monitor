import { useEffect, useRef, useState } from 'react';
import { ChartNoAxesCombined, Download, Search } from 'lucide-react';
import { HistoryGraphs, Measures } from './EngineHistory';
import { Dial, Hardware, Pager, Status } from './NetworkViews';
import { api } from './api';
import { UserManagement } from './App';
import NetworkTools from './NetworkTools';
import { AuditLog } from './Operations';
import { exportInventory, csvTable, download } from './inventoryFiles';
import { translator } from './i18n';

function SlaReport({ rows, period, sla, change, l, close, generate }) {
  const [items, setItems]=useState([]);
  const [done,finish]=useState(false);
  const [denied,setDenied]=useState(false);
  const [page,go]=useState(1);
  useEffect(()=>{
    let live=true;
    // Read availability only. At most one historical query at a time, even on a large site.
    async function load(){
      const output=[];
      for(const d of rows){
        let result;
        try {
          result=await api('/engine/hosts/'+d.id+'/history?'+period+'&summary=true');
          if(!Number.isFinite(result.samples) || (result.samples && !Number.isFinite(result.successes))) result={failed:true};
        } catch (error) {
          if(!live)return;
          if(error.status===401 || error.status===403) {
            setDenied(true);
            return;
          }
          result={failed:true};
        }
        if(!live)return;
        output.push({device:d,...result});
        if(output.length%4===0 || output.length===rows.length)setItems([...output]);
      }
      finish(true);
    }
    load();
    return ()=>{live=false;};
  },[rows,period]);
  const valid = Number(sla)>0 && Number(sla)<=100;
  const ratio = r=>r.samples ? r.successes*100/r.samples : null;
  const measured = items.filter(r=>ratio(r)!=null);
  const total = measured.reduce((n,r)=>n+r.samples,0);
  const successes = measured.reduce((n,r)=>n+r.successes,0);
  const missed = measured.filter(r=>ratio(r)<Number(sla));
  const sorted = [...items].sort((a,b)=>(ratio(a)??-1)-(ratio(b)??-1));
  function save(){
    const values=[['Name','IP','From UTC','To UTC','Successes','Checks','Availability %','Coverage %','Target %','Outcome'],
      ...sorted.map(r=>[r.device.name,r.device.ip,r.from?new Date(r.from*1000).toISOString():'',r.to?new Date(r.to*1000).toISOString():'',
        r.successes,r.samples,ratio(r)?.toFixed(4),r.coverage,sla,r.failed?'Error':!r.samples?'No data':ratio(r)<Number(sla)?'Below target':'Measured target met'])];
    download('homeii-sla.csv',csvTable(values),'text/csv;charset=utf-8');
  }
  return <section className="z-section z-stack">
    <div className="z-between">
      <h2>{l('זמינות לפי התקנים','Fleet availability')} · {items.length}/{rows.length}</h2>
      <button onClick={close}>{done?l('חזרה לדוחות','Back to reports'):l('ביטול','Cancel')}</button>
    </div>
    {denied && <div className="z-warning" role="alert">{l('הגישה לדוח נדחתה. יש לבדוק הרשאות.','Access denied. Check report permissions.')}</div>}
    {!done && !denied && <progress max={rows.length} value={items.length}/>}
    {done && <>
      <Measures items={[
        [l('בדיקות מוצלחות','Successful checks'),total?Number((100*successes/total).toFixed(3)):null,'%'],
        [l('מתחת ליעד','Below target'),valid?missed.length:null],
        [l('ללא נתונים','No data'),items.length-measured.length],
      ]}/>
      <div className="z-between">
        <label className="z-line-tools">SLA % <input aria-label="SLA %" type="number" min="0.01" max="100" step="0.01" value={sla} onChange={change}/></label>
        <Pager total={items.length} size={5} page={page} onChange={go} l={l}/>
        <button disabled={!valid} onClick={save}><Download size={16}/>{l('ייצוא דוח','Export SLA')} CSV</button>
      </div>
      <small>{l('הזמינות מחושבת מהבדיקות שהתקבלו. כיסוי חלקי מצביע על פערי מדידה.','Availability uses recorded checks only. Partial coverage indicates gaps.')}</small>
      {sorted.slice((page-1)*5,page*5).map(r=><button key={r.device.id} className="z-fleet-row" onClick={()=>generate(r.device)}>
        <strong>{r.device.name}</strong><bdi>{r.device.ip}</bdi>
        <small>{l('כיסוי','Coverage')} · {r.coverage!=null?r.coverage+'%':'—'}</small>
        <bdi className={valid && r.samples && ratio(r)<Number(sla)?'z-late':''}>{r.failed?l('שגיאה','Error'):r.samples?ratio(r).toFixed(3)+'%':'—'}</bdi>
      </button>)}
    </>}
  </section>;
}

export default function EngineOperations({ tab, language, user, l, stateName, stale, groups, devices, onDevice }) {
  const [rows, setRows] = useState([]);
  const [fleet,setFleet] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState(null);
  const [days, setDays] = useState(1);
  const today = new Date();
  const lastMonth = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 1, 1)).toISOString().slice(0, 7);
  const [month, setMonth] = useState(lastMonth);
  const slaKey = 'homeii-sla-' + user.username;
  const [sla, setSla] = useState(() => localStorage.getItem(slaKey) || '99.9');
  const [previous, setPrevious] = useState(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [group, setGroup] = useState('');
  const [loading, setLoading] = useState('');
  const [reportError, setReportError] = useState('');
  const reportHeading = useRef(null);
  useEffect(() => {
    if (report) reportHeading.current?.scrollIntoView?.({ block: 'nearest' });
  }, [report]);
  const t = translator(language);
  useEffect(() => {
    if (tab !== 'reports' || stale) return;
    setRows([]);
    setFleet(null);
    setReport(null);
    setPage(1);
    let cancelled = false;
    setBusy(true);
    setError('');
    (async () => {
      const all = [];
      for (let page = 1; page <= 100; page++) {
        const data = await api(`/engine/devices?page=${page}&limit=100`);
        if (cancelled) return;
        if (data.stale) throw new Error('Monitoring unavailable');
        all.push(...data.devices);
        if (!data.devices.length || all.length >= data.total) break;
      }
      if (!cancelled) setRows(all);
    })()
      .catch((e) => {
        if (!cancelled) setError(e.message);
      })
      .finally(() => {
        if (!cancelled) setBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [tab, stale]);
  if (tab === 'tools')
    return <NetworkTools {...{ l, devices, onDevice, stale }} />;
  if (tab === 'users') return <UserManagement t={t} currentUser={user} />;
  if (tab === 'audit') return <AuditLog t={t} language={language} />;
  const filtered = rows.filter(
    (d) =>
      (!group || (d.groups.length ? d.groups : ['']).includes(group.slice(1))) &&
      [d.name, d.ip, d.location, ...d.groups].join(' ').toLowerCase().includes(search.trim().toLowerCase())
  );
  const measured = filtered.filter((d) => d.status === 'online' && d.latency_ms != null);
  const counts = filtered.reduce(
    (result, d) => {
      result[d.status] = (result[d.status] || 0) + 1;
      return result;
    },
    { total: filtered.length, online: 0, offline: 0 }
  );
  const avg = measured.length
    ? Math.round((measured.reduce((a, d) => a + d.latency_ms, 0) / measured.length) * 100) / 100
    : null;
  const valid = !error && !busy && !stale && filtered.length > 0;
  function changeTarget(e){
    setSla(e.target.value);
    if(e.target.validity.valid && e.target.value)localStorage.setItem(slaKey,e.target.value);
  }
  const generate = async (d, period = days, calendar = month) => {
    setReportError('');
    setLoading(d.id);
    setReport(null);
    setPrevious(null);
    try {
      const path = '/engine/hosts/' + d.id + '/history?' + (period === 0 ? 'month=' + calendar : 'days=' + period);
      setReport({ ...(await api(path)), name: d.name, id: d.id, path });
    } catch (e) {
      setReportError(e.message);
    } finally {
      setLoading('');
    }
  };
  if(fleet && !stale) return <SlaReport rows={fleet} period={days===0?'month='+month:'days='+days}
    sla={sla} change={changeTarget} l={l} close={()=>setFleet(null)} generate={d=>{setFleet(null);generate(d);}}/>;
  return (
    <div className="z-stack z-report-index">
      <div className="z-between">
        <h1>{l('סטטיסטיקות', 'Reports and statistics')}</h1>
        <div className="z-line-tools">
        <button disabled={!valid || !!loading} onClick={()=>setFleet(filtered)}>{l('דוח SLA','SLA report')} · {filtered.length}</button>
        <button disabled={busy || stale || !!error || !rows.length} onClick={() => exportInventory(rows)}>
          <Download size={16} />
          {l('ייצוא מלאי', 'Export inventory')} CSV
        </button></div>
      </div>
      <div className="z-toolbar">
        <label className="z-search">
          <Search size={17} />
          <input
            type="search"
            placeholder={l('חיפוש התקן', 'Search devices')}
            aria-label={l('חיפוש התקן', 'Search devices')}
            value={search}
            disabled={!!loading}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
              setReport(null);
            }}
          />
        </label>
        <select
          aria-label={l('קטגוריה', 'Category')}
          value={group}
          disabled={!!loading}
          onChange={(e) => {
            setGroup(e.target.value);
            setPage(1);
            setReport(null);
          }}
        >
          <option value="">{l('כל הקטגוריות', 'All categories')}</option>
          {groups.map((g) => (
            <option key={g.name} value={':' + g.name}>
              {g.name || l('ללא קטגוריה', 'Ungrouped')}
            </option>
          ))}
        </select>
        <select
          aria-label={l('תקופת דוח', 'Report period')}
          value={days}
          disabled={!!loading}
          onChange={(e) => {
            const days = Number(e.target.value);
            setDays(days);
            if (report) generate(report, days);
            setReportError('');
          }}
        >
          {[1, 7, 30].map((n) => (
            <option key={n} value={n}>
              {n === 1 ? l('24 שעות', '24 hours') : n + l(' ימים', ' days')}
            </option>
          ))}
          <option value="0">{l('חודש מלא', 'Calendar month')}</option>
        </select>
        {days === 0 && (
          <input
            type="month"
            aria-label={l('חודש הדוח', 'Report month')}
            max={lastMonth}
            disabled={!!loading}
            value={month}
            onChange={(e) => {
              if (e.target.value && e.target.value <= lastMonth) {
                setMonth(e.target.value);
                if (report) generate(report, 0, e.target.value);
              }
            }}
          />
        )}
      </div>
      {busy && <div role="status">{l('טוען התקנים…', 'Loading devices…')}</div>}
      {(error || reportError) && (
        <div className="z-warning" role="alert">
          {error || reportError}
        </div>
      )}
      {valid && !report && (
        <section className="z-section z-stats">
          <div className="z-stats-summary">
            <Dial counts={counts} l={l} />
            <div className="z-copy">
              <h2>{l('מצב הרשת', 'Network status')}</h2>
              <small>
                {counts.offline} {l('ללא מענה', 'offline')}
              </small>
              {avg !== null && (
                <span>
                  <bdi dir="ltr">{avg} ms</bdi> · {l('תגובה ממוצעת', 'mean response')}
                </span>
              )}
              <small>{l('נכון לטעינת הדוח', 'At report load')}</small>
            </div>
          </div>
          {measured.length > 0 && (
            <div className="z-ranking">
              <h3>{l('זמני התגובה הגבוהים ביותר', 'Slowest responses')}</h3>
              {[...measured]
                .sort((a, b) => b.latency_ms - a.latency_ms)
                .slice(0, 5)
                .map((d, i, top) => (
                  <button key={d.id} disabled={!!loading} onClick={() => generate(d)}>
                    <span>{d.name}</span>
                    <span>
                      <i style={{ width: (100 * d.latency_ms) / (top[0].latency_ms || 1) + '%' }} />
                    </span>
                    <bdi dir="ltr">{d.latency_ms} ms</bdi>
                  </button>
                ))}
            </div>
          )}
        </section>
      )}
      {report && !stale && (
        <section className="z-section z-stack">
          <div className="z-between" ref={reportHeading}>
            <h2>{report.name}</h2>
            <button onClick={() => setReport(null)}>{l('לסיכום', 'Summary')}</button>
          </div>
          <Measures
            items={[
              [l('זמינות', 'Availability'), report.availability, '%'],
              [l('כיסוי מדידות', 'Coverage'), report.coverage, '%'],
              [l('בדיקות', 'Checks'), report.samples],
            ]}
          />
          <div className="z-sla">
            <label>
              SLA %
              <input
                min="0.01"
                max="100"
                step="0.01"
                type="number"
                value={sla}
                onChange={changeTarget}
              />
            </label>
            <strong className={report.availability >= Number(sla) ? 'z-ok' : 'z-late'}>
              {Number(sla) > 0 && Number(sla) <= 100 && report.availability != null
                ? report.availability >= Number(sla)
                  ? l('המדידות עומדות ביעד', 'Measured target met')
                  : l('מתחת ליעד', 'Below target')
                : '—'}
            </strong>
            {report.coverage < 100 && <small>{l('כיסוי חלקי', 'Partial coverage')}</small>}
            {!previous && (
              <button
                disabled={!!loading}
                onClick={async () => {
                  setLoading('previous');
                  try {
                    setPrevious(await api(report.path + '&previous=true'));
                  } catch {
                    setReportError(l('תקופת ההשוואה אינה זמינה', 'Comparison unavailable'));
                  } finally {
                    setLoading('');
                  }
                }}
              >
                {l('השוואה לתקופה הקודמת', 'Compare previous period')}
              </button>
            )}
          </div>
          {days === 0 && <small>{month} · UTC</small>}
          {previous && (
            <div className="z-compare">
              <small>{l('זמינות מול התקופה הקודמת', 'Availability vs. previous period')}</small>
              {[previous, report].map((r, i) => (
                <div key={i}>
                  <small>{i ? l('נוכחית', 'Current') : l('קודמת', 'Prior')}</small>
                  <span>
                    <i style={{ width: (r.availability || 0) + '%' }} />
                  </span>
                  <bdi>{r.availability == null ? '—' : r.availability + '%'}</bdi>
                  <small>
                    {l('כיסוי', 'Coverage')} {r.coverage}%
                  </small>
                </div>
              ))}
              {previous.availability != null && report.availability != null && (
                <small>
                  {l('שינוי בנקודות אחוז', 'Percentage point change')}{' '}
                  <bdi dir="ltr">{(report.availability - previous.availability).toFixed(2)}</bdi>
                </small>
              )}
            </div>
          )}
          <HistoryGraphs
            history={report}
            period={days === 0 ? month : days === 1 ? l('יממה', '24 hours') : days + l(' ימים', ' days')}
            {...{ language, l, stateName }}
          />
        </section>
      )}
      {!busy && !stale && !error && !report && (
        <section className="z-section">
          <h2>{l('דוח לפי התקן', 'Device reports')}</h2>
          {!filtered.length && <div className="z-empty">{l('אין התקנים בתצוגה', 'No matching devices')}</div>}
          {filtered.slice((page - 1) * 5, page * 5).map((d) => (
            <div className="z-report-row" key={d.id}>
              <Hardware device={d} />
              <div className="z-copy z-grow">
                <strong>{d.name}</strong>
                <small>
                  <bdi>{d.ip}</bdi> · {d.location}
                </small>
              </div>
              <Status {...{ l, stateName }} status={d.status} />
              <button disabled={!!loading} onClick={() => generate(d)}>
                <ChartNoAxesCombined size={16} />
                {loading === d.id ? l('טוען…', 'Loading…') : l('הפק דוח', 'Generate report')}
              </button>
            </div>
          ))}
          <Pager l={l} size={5} total={filtered.length} page={page} onChange={setPage} />
        </section>
      )}
    </div>
  );
}
