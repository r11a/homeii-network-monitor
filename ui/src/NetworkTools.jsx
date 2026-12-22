import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity, ArrowDown, ArrowUp, Calculator, Check, CircleAlert, Copy, Download, Gauge, Globe2,
  Grid3X3, LoaderCircle, Play, Plug, RefreshCw, Route, Search, X,
} from 'lucide-react';
import { api } from './api';
import { csvTable, download } from './inventoryFiles';
import { Pager, Switcher } from './NetworkViews';
import './network-tools.css';

const tools = [
  ['free_ips', Grid3X3, 'כתובות פנויות', 'Free addresses'],
  ['ping', Activity, 'פינג', 'Ping'],
  ['trace', Route, 'נתיב', 'Route'],
  ['dns', Globe2, 'DNS', 'DNS'],
  ['ports', Plug, 'פורטים', 'Ports'],
  ['speed', Gauge, 'מהירות', 'Speed'],
  ['subnet', Calculator, 'מחשבון רשת', 'Subnet'],
];

function ipNumber(ip) {
  const parts = ip.trim().split('.');
  if (parts.length!==4 || parts.some(o=>!/^(0|[1-9]\d{0,2})$/.test(o) || Number(o)>255)) return NaN;
  return parts.reduce((n,o)=>n*256+Number(o),0);
}
function validTarget(ip) {
  if(Number.isFinite(ipNumber(ip)))return true;
  if(!ip.includes(':') || !/^[0-9a-f:.]+$/i.test(ip))return false;
  try { return new URL('http://['+ip+']/').hostname.startsWith('['); }
  catch { return false; }
}

function ipString(n) {
  return [24,16,8,0].map(bits=>(n>>>bits)&255).join('.');
}

function Subnet({ l, network }) {
  const [base, bits] = network.split('/');
  const [ip, setIp] = useState(base);
  const [prefix, setPrefix] = useState(Number(bits));
  const size = 2**(32-prefix);
  const start = Math.floor(ipNumber(ip)/size)*size;
  const end = start + size - 1;
  const reserved = prefix < 31 ? 1 : 0;
  return <div className="nt-split">
    <section className="nt-panel nt-fields">
      <h2>{l('מחשבון רשת','Subnet calculator')}</h2>
      <label>{l('כתובת IP','IPv4 address')}<input value={ip} dir="ltr" onChange={e=>setIp(e.target.value)}/></label>
      <label>{l('אורך קידומת','Prefix length')}<select dir="ltr" value={prefix} onChange={e=>setPrefix(Number(e.target.value))}>
        {Array.from({length:33},(_,i)=><option value={i} key={i}>/{i} · {ipString(2**32 - 2**(32-i))}</option>)}
      </select></label>
      <small>{l('חישוב מקומי בלבד. הגדרות הרשת נשארות ללא שינוי.','Local calculation only. No network settings change.')}</small>
    </section>
    <section className="nt-panel nt-fields">
      {Number.isNaN(start) ? <p role="alert">{l('יש להזין כתובת IPv4 תקינה','Enter a valid IPv4 address')}</p> : <>
        <h2 dir="ltr">{ipString(start)}/{prefix}</h2>
        <Metrics rows={[
          [l('כתובות לשימוש','Usable addresses'),(size-2*reserved).toLocaleString()],
          [l('מסכת רשת','Netmask'),ipString(2**32-size)],
          [l('כתובת ראשונה','First host'),ipString(start+reserved)],
          [l('כתובת אחרונה','Last host'),ipString(end-reserved)],
          [l('כתובת רשת','Network'),ipString(start)],
          [l('כתובת שידור','Broadcast'),reserved?ipString(end):'—'],
        ]}/>
      </>}
    </section>
  </div>;
}

function ranges(items) {
  const groups = [];
  for (const ip of items) {
    const last = groups.at(-1);
    if (last && ipNumber(ip)===ipNumber(last.end)+1) {
      last.end = ip;
      last.count++;
    } else groups.push({ip, end:ip, count:1});
  }
  return groups;
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Home Assistant can also run over plain HTTP on a local network.
    const field=document.createElement('textarea');
    field.value=text;
    field.style.cssText='position:fixed;top:0;opacity:0';
    const before=document.activeElement;
    document.body.append(field);
    field.select();
    try { return !!document.execCommand?.('copy'); }
    catch { return false; }
    finally { field.remove(); before?.focus(); }
  }
}

function Dhcp({ data, l, close, refresh }) {
  const {network,dhcp={}}=data;
  const [fields,setFields]=useState({gateway:dhcp.gateway||'',start:dhcp.start||'',end:dhcp.end||''});
  const [table,setTable]=useState((dhcp.leases||[]).join('\n'));
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [base,prefix]=network.split('/');
  const edge=Number(prefix)<31?1:0;
  const valid=ip=>ipNumber(ip)>=ipNumber(base)+edge && ipNumber(ip)<ipNumber(base)+2**(32-prefix)-edge;
  const leases=new Set();
  let invalidRow=0;
  // Keep names and MACs in the browser. Accept tabular text or one IPv4 per line.
  for(const [index,line] of table.split(/\r?\n/).entries()) {
    if(!line.trim() || /^(?:hostname\s+mac address\s+ip|ip(?: address)?|static leases)$/i.test(line.trim()))continue;
    const ips=line.match(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g)||[];
    if(ips.length!==1 || !valid(ips[0])) { invalidRow=index+1; break; }
    leases.add(ips[0]);
  }
  const {gateway,start,end}=fields;
  const pool=start&&end?ipNumber(end)-ipNumber(start)+1:0;
  const bad=(gateway&&!valid(gateway))||((start||end)&&(!valid(start)||!valid(end)||pool<1));
  const warning=invalidRow?l('נדרשת כתובת אחת מהרשת בשורה ','Expected one subnet IP on line ')+invalidRow:
    bad?l('בדקו את הכתובות ואת סדר הטווח','Check the subnet and the order of the range'):
    leases.size>4096?l('עד 4,096 כתובות','Up to 4,096 addresses'):null;
  async function save(event) {
    event.preventDefault();
    if(busy || warning)return;
    setBusy(true);
    setError('');
    try {
      await api('/tools/dhcp',{method:'POST',body:JSON.stringify({network,...fields,leases:[...leases],revision:dhcp.revision??null})});
      refresh();
    } catch(e) {
      setError(e.status===409?l('הנתונים השתנו. רעננו לפני עריכה.','Settings changed. Refresh before editing.'):
        l('השמירה נכשלה. בדקו שהרשת זמינה והכתובות תקינות.','Could not save. Check the network and addresses.'));
      setBusy(false);
    }
  }
  return <form className="nt-panel nt-ledger nt-dhcp" onSubmit={save}>
    <div className="nt-row"><strong>{l('החרגות DHCP','DHCP exclusions')}</strong><bdi dir="ltr">{network}</bdi></div>
    <small>{l('הזינו את טווח החלוקה מהנתב. הנתונים נשמרים במוניטור בלבד, ללא סנכרון אוטומטי.','Use the pool shown on the router. These settings stay in Monitor and do not sync automatically.')}</small>
    <div className="nt-inputs">
      {Object.entries({gateway:l('כתובת הנתב','Gateway'),start:l('תחילת הטווח','Pool start'),end:l('סוף הטווח','Pool end')}).map(([key,title])=>
        <label key={key}>{title}<input dir="ltr" autoComplete="off" value={fields[key]} disabled={busy}
          onChange={e=>setFields({...fields,[key]:e.target.value.trim()})}/></label>)}
    </div>
    <label>{l('קיבועים והקצאות נוספות','Reservations and additional leases')}
      <textarea rows={4} dir="ltr" spellCheck={false} value={table} disabled={busy} maxLength={131072}
        placeholder={l('הדבקת טבלת Static leases או כתובת אחת בכל שורה','Paste the Static leases table or one address per line')}
        onChange={e=>setTable(e.target.value)}/>
    </label>
    {warning||error?<small role="alert" className="nt-failed">{warning||error}</small>:
      <small>{l('כתובות בטווח','Pool size')} · {pool}　 {l('כתובות ברשימה','Listed IPs')} · {leases.size}</small>}
    <div className="nt-row">
      <button type="submit" className="z-primary" disabled={!!warning||busy}>{l('שמירה ועדכון המפה','Save and refresh map')}</button>
      <button type="button" onClick={close} disabled={busy}>{l('ביטול','Cancel')}</button>
    </div>
  </form>;
}

function Addresses({ data, l, onDevice, refresh }) {
  const [editing,setEditing]=useState(false);
  const [mode, setMode] = useState('free');
  const [search, setSearch] = useState('');
  const [page,setPage] = useState(1);
  const [mapPage,setMapPage] = useState(1);
  const [selected,setSelected] = useState('');
  const [copied,setCopied] = useState('');
  const [hover,setHover] = useState('');
  const {known,items,network,checked,available} = data;
  const knownIPs=useMemo(()=>Object.keys(known).sort((a,b)=>ipNumber(a)-ipNumber(b)),[known]);
  const excluded=ip=>['gateway','pool','lease'].includes(known[ip]?.source);
  const reserved=knownIPs.filter(excluded).length;
  const configured=!!(data.dhcp?.gateway || data.dhcp?.start || data.dhcp?.leases?.length);
  const blocks=useMemo(()=>ranges(items),[items]);
  const [base, prefix]=network.split('/');
  const first=ipNumber(base) + (Number(prefix)<31?1:0);
  const needle=search.trim().toLowerCase();
  const exact = selected || (Number.isFinite(ipNumber(needle)) ? needle : '');
  const matches = (ip) => exact ? ip===exact : !needle ||
    (needle.includes('.')?ip.includes(needle):ip.split('.').at(-1).startsWith(needle)) ||
    known[ip]?.name?.toLowerCase().includes(needle);
  const rows=mode==='blocks' ? blocks : (mode==='free'?items:knownIPs).filter(matches);
  const size=mode==='blocks'?5:12;
  const visible=rows.slice((page-1)*size, page*size);
  const names={
    gateway:l('נתב','Gateway'),pool:l('טווח DHCP','DHCP pool'),lease:l('הקצאה מהנתב','Router lease'),
    monitored:l('בניטור','Monitored'), saved:l('שמור','Saved'), archived:l('סל מחזור','Archived'),
    discovered:l('התגלה ברשת','Discovered'), host:l('שרת הניטור','Monitoring host'), neighbor:'ARP',
  };
  const describe=ip=>known[ip] ? [known[ip].name!==ip && known[ip].name,names[known[ip].source],names[known[ip].dhcp]].filter(Boolean).join(' · ') : l('פנויה לכאורה','Candidate');
  const choose=(next,query='',exact='')=>{
    setMode(next);setPage(1);setSearch(query);setSelected(exact);setCopied('');
  };
  function exportRows(){
    const table=mode==='blocks'
      ? [[l('התחלה','First'),l('סוף','Last'),l('כמות','Count')],...rows.map(r=>[r.ip,r.end,r.count])]
      : [['IP',l('מצב','Status'),l('שם','Name')],...rows.map(ip=>[ip,known[ip]?[names[known[ip].source],names[known[ip].dhcp]].filter(Boolean).join(' · '):l('מועמדת להקצאה','Candidate'),known[ip]?.name])];
    download('homeii-'+base+'-'+mode+'.csv',csvTable(table),'text/csv;charset=utf-8');
  }
  const offset=(mapPage-1)*256;
  const mapSize=Math.min(checked-offset,256);
  const focus=hover||exact;
  function moveFocus(event,index) {
    const cols=Math.min(mapSize,16);
    const delta={ArrowLeft:-1,ArrowRight:1,ArrowDown:cols,ArrowUp:-cols}[event.key];
    if(!delta)return;
    event.preventDefault();
    const next=event.currentTarget.parentElement.children[index+delta];
    if(next) next.focus();
  }
  return <div className="nt-split nt-addresses">
    <section className="nt-panel nt-capacity">
      <div className="nt-row">
        <div><small>{configured?l('מוכרות ומוחרגות','Known or excluded'):l('תפוסת הרשת','Network usage')}</small>
          <strong dir="ltr">{Math.round(100*knownIPs.length/checked)}%</strong></div>
        <div className="nt-legend">
          <span><i/>{l('מועמדות','Candidates')} <b>{available}</b></span>
          <span><i className="nt-taken"/>{l('מוכרות','Known')} <b>{knownIPs.length-reserved}</b></span>
          {configured&&<span><i className="nt-reserved"/>{l('החרגות נוספות','Other exclusions')} <b>{reserved}</b></span>}
        </div>
      </div>
      <div className="nt-map" dir="ltr" role="group" aria-label={l('מפת כתובות','Address map')}
        style={{'--cols':Math.min(16,mapSize)}} onMouseLeave={()=>setHover('')} onBlur={()=>setHover('')}>
        {Array.from({length:mapSize},(_,i)=>{
          const ip=ipString(first+offset+i);
          return <button key={ip} type="button" aria-label={ip+' · '+describe(ip)} aria-pressed={ip===selected}
            className={excluded(ip)?'nt-reserved':known[ip]?'nt-taken':''} tabIndex={i===0?0:-1}
            onKeyDown={e=>moveFocus(e,i)} onFocus={()=>setHover(ip)}
            onMouseEnter={()=>setHover(ip)}
            onClick={()=>ip===selected?choose(mode):choose(known[ip]?'known':'free',ip,ip)}/>;
        })}
      </div>
      <div className="nt-extent">
        {focus ? <><bdi dir="ltr">{focus}</bdi> · {describe(focus)}</> :
          <bdi dir="ltr">{ipString(first+offset)} – {ipString(first+offset+mapSize-1)}</bdi>}
      </div>
      <Pager l={l} page={mapPage} size={256} total={checked} onChange={p=>{setMapPage(p);choose(mode);}}/>
      <button type="button" className="nt-configure" onClick={()=>setEditing(!editing)} aria-expanded={editing}>
        {editing?l('חזרה למפה','Back to map'):configured?l('עריכת DHCP','Edit DHCP'):l('הגדרת DHCP','Set up DHCP')}
      </button>
    </section>
    {editing?<Dhcp {...{data,l,refresh}} close={()=>setEditing(false)}/>:
    <section className="nt-panel nt-ledger">
      <div className="nt-row">
        <Switcher label={l('סוג כתובות','Address view')} value={mode} onChange={next=>choose(next)}
          items={[[ 'free',l('פנויות','Candidates') ],['blocks',l('טווחים רציפים','Ranges')],['known',configured?l('מוחרגות','Excluded'):l('בשימוש','In use')]]}/>
        <button className="nt-export" disabled={!rows.length} onClick={exportRows} aria-label={l('ייצוא התוצאות ל־CSV','Export results to CSV')}>
          <Download size={15}/><span>CSV</span>
        </button>
      </div>
      <div className="nt-row nt-search-line">
        <strong>{mode==='blocks'?l('טווחים רציפים','Contiguous ranges'):l('כתובות','Addresses')} · {rows.length}</strong>
        {mode!=='blocks' && <div className="nt-search"><Search size={15}/>
          <input value={search} aria-label={l('חיפוש כתובת','Search addresses')} dir="auto"
            placeholder={l('כתובת או סיומת','IP or last octet')} onChange={e=>choose(mode,e.target.value)}/>
          {search && <button aria-label={l('ניקוי חיפוש','Clear search')} onClick={()=>choose(mode)}><X size={14}/></button>}
        </div>}
      </div>
      {!rows.length ? <p className="nt-none">{search?l('אין התאמה לחיפוש','No matches'):mode==='known'?l('אין כתובות מוכרות','No known addresses'):l('אין כתובות פנויות בטווח הזה','No candidates in this subnet')}</p> :
        <div className={'nt-grid nt-'+mode}>
          {visible.map(row=>{
            if(mode==='blocks')return <div key={row.ip} className="nt-range"><bdi dir="ltr">{row.ip}{row.count>1?' – '+row.end:''}</bdi><b>{row.count}</b></div>;
            const device=known[row];
            const content=<><bdi dir="ltr">{row}</bdi>{device && <small>{describe(row)}</small>}</>;
            if(device && !device.id)return <div className="nt-cell" key={row} title={describe(row)}>{content}</div>;
            if(device)return <button key={row} className="nt-cell" title={describe(row)} onClick={()=>onDevice(device.id)}>{content}</button>;
            return <button className="nt-cell" key={row} aria-label={l('העתקה ','Copy ')+row}
              onClick={async()=>setCopied(await copyText(row)?row:'!'+row)}>
              {content}{copied===row?<Check size={15}/>:<Copy size={14}/>}
            </button>;
          })}
        </div>}
      <div className="nt-row nt-paging">
        <small role="status">{copied.startsWith('!') ? <>{l('להעתקה ידנית','Copy manually')} <bdi>{copied.slice(1)}</bdi></> :
          copied ? <>{l('הועתקה','Copied')} <bdi>{copied}</bdi></> : mode==='free'?l('לחיצה על כתובת להעתקה','Select an IP to copy'):null}</small>
        <Pager {...{l,page,size}} total={rows.length} onChange={p=>{setPage(p);setCopied('');}}/>
      </div>
      <p className="nt-advice"><CircleAlert size={15}/><span>
        {data.partial && <b>{l('מידע הגילוי חלקי. ','Discovery data is incomplete. ')}</b>}
        {configured?<>{data.dhcp.start&&<><bdi dir="ltr">DHCP {data.dhcp.start} – {data.dhcp.end}</bdi>{' · '}</>}
          {l('עדכון ידני','Manual update')} · <bdi>{new Date(data.dhcp.revision).toLocaleDateString()}</bdi>
          {' · '}{l('ודאו זמינות בנתב לפני הקצאה.','Verify on the router before assignment.')}</>:l('לפי המלאי וטבלת השכנים. לפני הקצאה בדקו בנתב את טווח ה־DHCP והכתובות השמורות.','Based on inventory and neighbors. Check DHCP leases, pool and reservations before assigning an IP.')}
      </span></p>
    </section>}
  </div>;
}

function Metrics({ rows }) {
  return <div className="nt-metrics">
    {rows.map(([label,value,unit])=><div key={label}><small>{label}</small><strong dir="ltr">{value??'—'}{value!=null && unit && <small>{unit}</small>}</strong></div>)}
  </div>;
}

function Measurement({ type, report, l }) {
  const { value:d, target, previous, stamp }=report;
  const [page, setPage]=useState(1);
  let body, title, note;
  let state=d.status;
  if(type==='ping') {
    const count=d.transmitted || 0;
    if(!count) state='unknown';
    title=!count?l('אין מדידה','No measurement'):!d.received?l('אין מענה','No reply'):l('זמן תגובה','Response time');
    const delta=previous?.latency_avg_ms!=null && d.latency_avg_ms!=null ? d.latency_avg_ms-previous.latency_avg_ms : null;
    body=<>
      <Metrics rows={[
        [l('ממוצע','Average'),d.latency_avg_ms,'ms'],[l('אובדן מנות','Packet loss'),count?d.loss_pct:null,'%'],
        [l('מינימום','Minimum'),d.latency_min_ms,'ms'],[l('מקסימום','Maximum'),d.latency_max_ms,'ms'],
      ]}/>
      {count>0 && <><div className="nt-packages" dir="ltr">{Array.from({length:count},(_,i)=><i key={i} className={i<d.received?'received':''}/>)}</div>
        <small>{l('מנות שהתקבלו','Packets received')} · <bdi dir="ltr">{d.received} / {count}</bdi></small></>}
      {delta!==null && <p>{l('שינוי מהממוצע הקודם','Change from previous mean')} · <bdi dir="ltr">{delta>0?'+':''}{delta.toFixed(1)} ms</bdi></p>}
    </>;
    note=!count ? l('בדקו שכלי הפינג זמין בשרת.','Check ping availability on the host.') :
      !d.received ? l('היעד עשוי לחסום ICMP. השוו למדידות הניטור.','ICMP may be filtered. Compare with monitoring history.') : null;
  } else if(type==='speed'){
    title=d.download_mbps||d.upload_mbps?l('קצב העברה','Throughput'):l('לא התקבלה מדידת מהירות','No speed measurement');
    const scale=Math.max(d.download_mbps||0,d.upload_mbps||0,1);
    body=d.download_mbps || d.upload_mbps ? <>
      {[[ArrowDown,l('הורדה','Download'),d.download_mbps],[ArrowUp,l('העלאה','Upload'),d.upload_mbps]].map(([Icon,label,n])=>
        <div className="nt-speed" key={label}><Icon size={16}/>{label}<strong dir="ltr">{n} Mbps</strong>
          <div><i style={{width:(100*n/scale)+'%'}}/></div></div>)}
      <Metrics rows={[[l('השהיה','Latency'),d.ping_ms,'ms'],[l('הורדה קודמת','Previous download'),previous?.download_mbps,'Mbps']]}/>
    </> : <p>{l('בדקו את חיבור השרת לאינטרנט ואת זמינות שירות המדידה.','Check internet connectivity and the speed test service on the monitoring host.')}</p>;
  } else if(type==='dns'){
    state=d.reverse_host?'healthy':'unknown';
    title=d.reverse_host?l('שם מארח','Hostname'):l('לא נמצא שם מארח','No hostname returned');
    body=<><h2 dir="ltr">{d.reverse_host||'—'}</h2>
      <small>{l('כתובות בתשובה','Returned addresses')}</small>
      <bdi dir="ltr">{d.addresses?.join(' · ')||'—'}</bdi></>;
    if(!d.reverse_host) note=l('אין תשובת DNS הפוכה. ייתכן שלא הוגדרה רשומת PTR.','No reverse lookup result. A PTR record may be missing.');
  } else {
    const path=type==='trace';
    const rows=(path?d.hops:d.ports)||[];
    const ok=row=>path?row.address!=='*':row.open;
    const reached=path && rows.some(r=>r.address===target);
    if(path)state=reached?'healthy':'unknown';
    title=path?(reached?l('הנתיב הגיע ליעד','Target reached'):l('היעד לא אושר','Destination unconfirmed')):l('מצב חיבורים','Connection status');
    const scale=Math.max(1,...rows.map(r=>r.latency_ms||0));
    body=<><p>{path?l('תחנות שהגיבו','Responding hops'):l('חיבורים שהצליחו','Successful connections')} · <bdi dir="ltr">{rows.filter(ok).length} / {rows.length}</bdi></p>
      {rows.slice((page-1)*6,page*6).map((row,i)=><div key={i} className="nt-hop" data-ok={ok(row)}>
        <bdi>{path?row.hop:row.port}</bdi><bdi>{path?(ok(row)?row.address:l('אין מענה','No reply')):row.service}</bdi>
        {path?<div><i style={{width:(row.latency_ms||0)*100/scale+'%'}}/></div>:<span>{row.open?l('מחובר','Connected'):l('אין חיבור','No connection')}</span>}
        <bdi dir="ltr">{ok(row) && row.latency_ms!=null?row.latency_ms+' ms':'—'}</bdi>
      </div>)}
      <Pager l={l} page={page} size={6} total={rows.length} onChange={setPage}/>
    </>;
    if(!rows.length) note=l('לא התקבלו תוצאות מהשרת.','No results from the monitoring host.');
  }
  return <section className="nt-panel nt-result">
    <div className="nt-row"><h2 data-state={state}>{title}</h2><small><bdi>{target}</bdi> · {stamp}</small></div>
    {body}{note && <p>{note}</p>}
    {(d.output||d.error) && <details><summary>{l('פלט הבדיקה','Test output')}</summary><pre dir="ltr">{d.output||d.error}</pre></details>}
  </section>;
}

export default function NetworkTools({ l, devices, onDevice, stale }) {
  const [tool,setTool]=useState('free_ips');
  const [target,setTarget]=useState('');
  const [ports,setPorts]=useState('80,443,554,8000,8080,22');
  const [reports,setReports]=useState({});
  const [busy,setBusy]=useState('');
  const [errors,setErrors]=useState({});
  const error=errors[tool];
  const [requested,setRequested]=useState('');
  const failure=(id,details)=>setErrors(prev=>({...prev,[id]:details}));
  const serial=useRef(0);
  const ledger = reports.free_ips?.value;
  const address=tool==='free_ips';
  const needsTarget=!address && !['speed','subnet'].includes(tool);
  const ip=needsTarget?target.trim():'';
  const valid=!needsTarget||validTarget(ip);
  const report=reports[tool];
  const current=report?.target===ip && (tool!=='ports'||report.ports===ports)?report:null;
  const pending=busy===tool;
  const failed=Boolean(error);
  const active=tools.find(([id])=>tool===id);
  const ToolIcon=active[1];
  const suggestions = new Map(devices.map(d => [d.ip,d.name]));
  for (const [key,row] of Object.entries(ledger?.known||{})) if(row.id)suggestions.set(key,row.name);
  async function run(id, network='') {
    const token=++serial.current;
    setBusy(id);
    failure(id,null);
    if(id==='free_ips')setRequested(network);
    try {
      const res=await api('/tools/run',{method:'POST',body:JSON.stringify({
        tools:[id],target:ip,...(network?{network}:{}),...(id==='ports'?{ports}:{}),
      })});
      if(token!==serial.current) return;
      const value=res.tools?.[id];
      if(!value || (id==='free_ips' && (!value.ok || !value.known || value.truncated || value.items?.length!==value.available))) {
        failure(id,{code:value?.error,networks:value?.networks});
        return;
      }
      const stamp=new Date((res.finished_at||Date.now()/1000)*1000).toLocaleTimeString('en-GB');
      setReports(prev=>({...prev,[id]:{value,target:ip,stamp,ports,token,previous:prev[id]?.target===ip?prev[id].value:null}}));
    } catch {
      if(token===serial.current)failure(id,{});
    } finally {
      if(token===serial.current)setBusy('');
    }
  }
  useEffect(()=>{
    const timer=setTimeout(()=>run('free_ips'),0);
    return ()=>{clearTimeout(timer);serial.current++;};
  },[]);
  const message={
    inventory_stale:l('המלאי אינו עדכני. רעננו לאחר חידוש הניטור.','Inventory is stale. Refresh once monitoring resumes.'),
    invalid_network:l('בחרו רשת IPv4 מוגדרת.','Choose a configured IPv4 network.'),
    network_too_large:l('בחרו רשת עד 65,536 כתובות.','Select a subnet of up to 65,536 addresses.'),
  }[error?.code] || l('הבדיקה לא הושלמה. בדקו את החיבור ונסו שוב.','Check the connection and retry.');
  const nets=error?.networks || ledger?.networks || [];
  const subnet=requested || ledger?.network || '';
  return <div className="nt-workspace">
    <div className="nt-row nt-title">
      <h1>{l('כלי רשת','Network tools')}</h1>
      {address && <div className="nt-actions">
        {report && !failed && <small>{report.stamp}</small>}
        {nets.length>1?<select aria-label={l('רשת','Network')} dir="ltr" value={subnet} disabled={!!busy} onChange={e=>run(tool,e.target.value)}>
          {!subnet && <option value="">—</option>}
          {nets.map(net=><option key={net}>{net}</option>)}
        </select>:<bdi dir="ltr">{subnet}</bdi>}
        <button aria-label={l('רענון כתובות','Refresh addresses')} title={l('רענון כתובות','Refresh addresses')} disabled={!!busy} onClick={()=>run(tool,subnet)}>
          <RefreshCw size={16} className={pending?'nt-spin':''}/>
        </button>
      </div>}
    </div>
    <div className="nt-tools" role="group" aria-label={l('בחירת כלי','Select tool')}>
      {tools.map(([id,Icon,he,en])=><button key={id} aria-pressed={tool===id} onClick={()=>setTool(id)}>
        {busy===id?<LoaderCircle className="nt-spin" size={17}/>:<Icon size={17}/>}<span>{l(he,en)}</span>
      </button>)}
    </div>
    {address ? (failed||stale?<p className="nt-failed" role="alert">{stale?l('הניטור אינו עדכני. רעננו את המלאי.','Monitoring is stale. Refresh the inventory.'):message}</p>:
      pending||!ledger?<div className="z-loading" role="status">{l('טוען מפת כתובות…','Loading addresses…')}</div>:
      <Addresses data={ledger} refresh={()=>run('free_ips',ledger.network)} key={report.token} {...{l,onDevice}}/>) :
    tool==='subnet'?<Subnet l={l} network={ledger?.network||'192.168.1.0/24'}/>:
    <div className="nt-split">
      <form className="nt-panel nt-fields" onSubmit={e=>{e.preventDefault();if(!busy&&valid)run(tool);}}>
        <h2>{l(active[2],active[3])}</h2>
        {needsTarget ? <>
          <label>{l('כתובת יעד','Target address')}
            <input value={target} list="nt-targets" dir="ltr" disabled={pending} autoComplete="off" placeholder="192.168.1.100" onChange={e=>{setTarget(e.target.value);failure(tool,null);}}/>
          </label>
          <datalist id="nt-targets">{Array.from(suggestions,([ip,name])=><option value={ip} key={ip}>{name}</option>)}</datalist>
          {suggestions.get(ip) && <small dir="auto">{suggestions.get(ip)}</small>}
          {ip && !valid && <span className="nt-failed">{l('יש להזין כתובת IP תקינה','Enter a valid IP address')}</span>}
          {tool==='ports' && <label>{l('פורטים','Ports')}<input dir="ltr" required disabled={pending} value={ports} onChange={e=>{setPorts(e.target.value);failure(tool,null);}}/></label>}
        </>:<p>{l('מדידת החיבור לאינטרנט משרת הניטור. הבדיקה משתמשת בתעבורת רשת.','Measures bandwidth from the monitoring server and uses internet traffic.')}</p>}
        <button className="z-primary" disabled={!!busy||!valid}>{pending?<LoaderCircle className="nt-spin" size={16}/>:<Play size={15}/>}
          {pending?l('בודק…','Testing…'):busy?l('בדיקה אחרת פעילה','Another test is running'):l('הרצת בדיקה','Run test')}
        </button>
      </form>
      {current && !pending && !failed ? <Measurement key={report.token} type={tool} report={current} l={l}/>:
        <div className="nt-panel nt-empty" role="status">
          {failed ? <CircleAlert/> : <ToolIcon/>}
          <h3>{failed?message:pending?l('ממתינים לתשובת השרת…','Waiting for the host…'):[
            null,l('זמן תגובה ואובדן מנות','Response time and packet loss'),l('תחנות וזמני תגובה בדרך ליעד','Hops and response times to the destination'),
            l('שם מארח וכתובות DNS','Reverse lookup and DNS addresses'),l('מצב חיבור וזמן תגובה לכל שירות','Connection status and latency by service'),
            l('הורדה, העלאה והשהיה','Download, upload and latency')
          ][tools.indexOf(active)]}</h3>
          {!pending && !failed && needsTarget && <small>{l('בחרו התקן מהמלאי או הקלידו כתובת IP','Choose a monitored device or type an IP address')}</small>}
        </div>}
    </div>}
  </div>;
}
