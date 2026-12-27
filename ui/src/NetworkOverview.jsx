import { useRef, useState } from 'react';
import {
  ArrowDownLeft, ArrowUpRight, Cable, CheckCircle2, ArrowLeft, ArrowRight, CircleAlert, Clock3,
  EthernetPort, Info, Search, Signal, Thermometer, Wifi, X
} from 'lucide-react';
import { Pager } from './NetworkViews';
import NetworkMap, { band, countRadio, display, keyOf, radioKey, rate, sumPorts, clientName, hasPower } from './NetworkMap';
import NetworkPower from './NetworkPower';
import { RadioHealth, Replay } from './NetworkHistory';
import './network-overview.css';
import './network-history.css';

const weak = w => w.weak === true;
const time = t => new Date(t * 1000).toLocaleTimeString('en-GB',{hour12:false});

function EquipmentName({device:d, l, onDevice}) {
  const body=<><bdi>{d.name}</bdi>{onDevice && <ArrowUpRight size={15}/>}</>;
  return <div className="hnm-identity">
    <span className="hnm-symbol">{d.kind==='wifi'?<Wifi/>:<EthernetPort/>}</span>
    <div>
      {onDevice?<button className="hnm-link" onClick={()=>onDevice(d.id)}>{body}</button>:<strong>{body}</strong>}
      <small dir="ltr">{[d.ip,d.model,d.firmware].filter(Boolean).join(' · ')}</small>
    </div>
    <div className="hnm-vitals">
      {d.temperature!=null && <bdi dir="ltr"><Thermometer size={15}/>{d.temperature}°C</bdi>}
      <small>{d.stamp ? <bdi>{time(d.stamp)}</bdi>:d.status==='offline'?l('מנותק','Offline'):l('ללא מדידה','No reading')}</small>
    </div>
  </div>;
}

function PortChart({device:d, byPort, choose, selected, l, onDevice}) {
  const peak=Math.max(1,...d.ports.flatMap(p=>[p.in_bps||0,p.out_bps||0]));
  return <section className="hnm-box hnm-switch">
    <EquipmentName {...{device:d,l,onDevice}}/>
    <div className="hnm-rate-summary">
      <span><ArrowDownLeft/>{l('כניסה למתג','Switch ingress')} <bdi dir="ltr">{rate(sumPorts(d,'in_bps'))}</bdi></span>
      <span><ArrowUpRight/>{l('יציאה מהמתג','Switch egress')} <bdi dir="ltr">{rate(sumPorts(d,'out_bps'))}</bdi></span>
    </div>
    <div className="hnm-port-row hnm-labels">
      <span>{l('פורט וקישור','Port and link')}</span><span>{l('תעבורה יחסית','Relative traffic')}</span>
      <span>{l('נכנס','In')}</span><span>{l('יוצא','Out')}</span><span>MAC</span>
    </div>
    {d.ports.map(p=>{
      const id=keyOf(d.id,p.port), peers=byPort.get(id)||[];
      const linked=peers.find(c=>c.equipment)?.equipment;
      const issue=(p.required && !p.up) || p.errors>0 || [4,6].includes(p.poe_state);
      return <button key={id} className="hnm-port-row" aria-pressed={selected===id}
        onClick={()=>choose(id)} aria-label={d.name+' · '+p.port+' · '+peers.length+' MAC'}>
        <span className="hnm-port-title">
          <i className={issue?'bad':p.up?'up':''}/>
          <span><bdi>{linked ? p.port+' · '+linked.name : p.port}</bdi>
            <small>{p.up?<bdi dir="ltr">{rate(p.speed_bps)}</bdi>:l('אין קישור','Link down')}
              {p.watts!=null && <bdi dir="ltr"> · {p.watts} W</bdi>}</small>
          </span>
        </span>
        <span className="hnm-bars" dir="ltr" aria-hidden="true">{[p.in_bps,p.out_bps].map((n,i)=>
          <i key={i} style={{width:(n||0)*100/peak+'%',minWidth:n>0?2:0}}/>)}</span>
        <bdi dir="ltr">{p.up?rate(p.in_bps):'—'}</bdi><bdi dir="ltr">{p.up?rate(p.out_bps):'—'}</bdi>
        <span className="hnm-number">{peers.length || '—'}</span>
      </button>;
    })}
    {!d.ports.length && <p>{l('טרם התקבלו נתוני פורטים.','No port data received.')}</p>}
    <small className="hnm-note"><Info size={15}/>
      {l('סך התעבורה בכל הפורטים, כולל תעבורה פנימית.','Totals include internal traffic on switch ports.')}
      <bdi>{d.poe_w!=null?'PoE '+d.poe_w+' W':l('צריכת PoE לא דווחה','PoE usage unavailable')}</bdi>
    </small>
  </section>;
}

function AccessPoint({device:d, uplink, choose, selected, l, onDevice, stations}) {
  const port=d.ports.find(p=>p.up) || d.ports[0];
  const count=countRadio(d) ?? (stations.length||null);
  const bad=stations.filter(weak).length;
  return <article className="hnm-box hnm-ap">
    <EquipmentName {...{device:d,l,onDevice}}/>
    <button className="hnm-ap-line" aria-pressed={selected===d.id} onClick={()=>choose(d.id)}>
      <span><b>{count??'—'}</b> {count===1?l('חיבור','connection'):l('חיבורים','connections')}</span>
      <span><Cable size={15}/>{uplink && <><bdi>{uplink}</bdi> · </>}<bdi dir="ltr">{port?.up?rate(port.speed_bps):'—'}</bdi></span>
    </button>
    {d.radios.length>0 && <div className="hnm-radios">
      {[...d.radios].sort((a,b)=>a.band-b.band).map(r=><div key={r.radio}>
        <span className="hnm-ring" data-band={r.band} style={{'--arc':(r.load??0)*3.6+'deg'}} title={l('ניצול ערוץ','Channel utilization')}>
          <bdi dir="ltr">{r.load==null?'—':r.load+'%'}</bdi>
        </span>
        <span><strong dir="ltr">{r.band?r.band+' GHz':'#'+r.radio}</strong>
          <small>{l('ערוץ','Ch.')} {r.channel||'—'} · {r.clients??'—'} {l('לקוחות','clients')}</small></span>
      </div>)}
    </div>}
    <div className="hnm-ap-detail">
      <span><bdi dir="ltr">↓ {rate(port?.in_bps)}</bdi><bdi dir="ltr">↑ {rate(port?.out_bps)}</bdi></span>
      {bad>0?<button className="hnm-weak" onClick={()=>choose(d.id,true)}><Signal size={15}/>{bad===1?l('אות חלש במכשיר אחד','1 weak signal'):bad+' '+l('עם אות חלש','weak signals')}</button>:
        <small>{l('האחוזים מציינים ניצול ערוץ','Percentages show channel use')}</small>}
    </div>
  </article>;
}

function ClientTable({rows, l, names, scope, scopes, inspect, filter, setFilter, query, setQuery, page, go, sort, sortBy}) {
  const table=useRef(null);
  const text=query.trim().toLowerCase();
  const matches=w=>w.ap===scope || radioKey(w.ap,band(w.mhz))===scope;
  const visible=rows.filter(c=> {
    const found=!scope || c.wifi.some(matches) || c.paths.some(p=>keyOf(p.switch,p.port)===scope || keyOf(p.switch,null)===scope);
    if (!found || (filter==='weak' && !c.wifi.some(w=>weak(w)&&(!scope||matches(w)||!c.wifi.some(matches)))) || (filter==='wifi' && !c.wifi.length) ||
        (filter==='bridge' && c.wifi.length)) return false;
    return [c.name,c.mac,c.vendor,c.ip,...c.paths.map(p=>p.port),...c.wifi.map(w=>names.get(w.ap))]
      .join(' ').toLowerCase().includes(text);
  });
  const signal=c=>Math.min(...c.wifi.map(w=>w.signal??1),1);
  const activity=c=>c.wifi.reduce((sum,w)=>sum+(w.sent_bps||0)+(w.received_bps||0),0);
  visible.sort((a,b)=> (sort==='signal'?signal(a)-signal(b):sort==='activity'?activity(b)-activity(a):0) ||
    (a.name||a.vendor||a.mac).localeCompare(b.name||b.vendor||b.mac));
  const size=12, current=Math.min(page,Math.max(1,Math.ceil(visible.length/size)));
  return <section className="hnm-box hnm-clients" ref={table}>
    <div className="z-between">
      <h2>{l('מכשירים וחיבורים','Devices and connections')} <small aria-live="polite">{visible.length} / {rows.length}</small></h2>
      <div className="z-switch">{[['all',l('הכול','All')],['wifi','Wi-Fi'],['bridge',l('דרך מתג','Switch only')],['weak',l('אות חלש','Weak signal')]].map(([key,label])=>
        <button key={key} aria-pressed={filter===key} onClick={()=>{setFilter(key);go(1);}}>{label}</button>)}</div>
    </div>
    <div className="hnm-tools">
      <div><Search size={17}/><input type="search" aria-label={l('חיפוש חיבורים','Search connections')}
        placeholder={l('שם, יצרן, IP או MAC','Name, vendor, IP or MAC')} value={query}
        onChange={e=>{setQuery(e.target.value);go(1);}}/></div>
      <select aria-label={l('מיקום ברשת','Connection path')} value={scope} onChange={e=>{scopes.choose(e.target.value);go(1);}}>
        <option value="">{l('כל הפורטים ונקודות הגישה','All ports and access points')}</option>
        {scopes.list.map(([key,label])=><option value={key} key={key}>{label}</option>)}
      </select>
      <select aria-label={l('מיון','Sort connections')} value={sort} onChange={e=>{sortBy(e.target.value);go(1);}}>
        <option value="signal">{l('אות חלש תחילה','Weakest first')}</option>
        <option value="activity">{l('תעבורת Wi-Fi גבוהה','Most Wi-Fi traffic')}</option>
        <option value="name">{l('לפי שם','By name')}</option>
      </select>
    </div>
    {(scope||query||filter!=='all') && <button className="hnm-clear" onClick={()=>{scopes.choose('');setFilter('all');setQuery('');go(1);}}>
      <X size={14}/>{l('ניקוי סינון','Clear filters')}</button>}
    <div className="hnm-client hnm-labels">
      <span>{l('מכשיר ויצרן','Device and vendor')}</span><span>{l('כתובות','Addresses')}</span>
      <span>{l('נתיב שנצפה','Observed path')}</span><span>{l('עוצמת אות','Signal')}</span>
      <span>{l('קצב קישור','Link rate')} · TX / RX</span><span>{l('תעבורה אלחוטית','Wi-Fi traffic')}</span>
    </div>
    {visible.slice((current-1)*size,current*size).map(c=><button key={c.mac} className="hnm-client" onClick={()=>inspect(c,c.wifi.find(matches)||c.wifi[0])}>
      <span><strong><bdi>{c.name||c.vendor||l('ללא שם','Unnamed')}</bdi></strong>
        <small><bdi>{c.name && c.vendor?c.vendor:c.name?l('יצרן לא ידוע','Unknown vendor'):c.vendor?l('לפי קידומת MAC','MAC vendor'):l('זיהוי חלקי','Partial identity')}</bdi></small>
      </span>
      <span><bdi dir="ltr">{c.ip||'—'}</bdi><small dir="ltr">{c.mac.toUpperCase()}</small></span>
      <span>{c.wifi.map(w=><bdi key={w.ap} className="hnm-via"><Wifi size={14}/>{names.get(w.ap)}{band(w.mhz)?' · '+band(w.mhz)+' GHz':''}</bdi>)}
        {c.paths.map(p=><small key={keyOf(p.switch,p.port)}><bdi>{names.get(p.switch)} · {p.port}</bdi> · {p.via}</small>)}</span>
      <span>{c.wifi.map(w=><bdi key={w.ap} className={weak(w)?'hnm-weak':'hnm-via'} dir="ltr"><Signal size={16}/>{w.signal==null?'—':w.signal+' dBm'}</bdi>)}
        {!c.wifi.length && '—'}</span>
      <span>{c.wifi.map(w=><span key={w.ap}><bdi dir="ltr">{w.tx??'—'} / {w.rx??'—'} Mbps</bdi><small dir="ltr">{w.mhz? w.mhz+' MHz':''}{w.vlan!=null?' · VLAN '+w.vlan:''}</small></span>)}
        {!c.wifi.length && '—'}</span>
      <span>{c.wifi.map(w=><span key={w.ap}><bdi dir="ltr">TX {rate(w.sent_bps)}</bdi><small dir="ltr">RX {rate(w.received_bps)}</small></span>)}
        {!c.wifi.length && '—'}</span>
    </button>)}
    {!visible.length && <p>{l('אין חיבורים תואמים בדיווח הנוכחי.','No matching connections in this reading.')}</p>}
    <Pager {...{l,size,page:current,total:visible.length}} onChange={next=>{
      go(next);
      table.current?.scrollIntoView?.({block:'start'});
    }}/>
    <small className="hnm-note">{l('Wi-Fi מציין שיוך לנקודת גישה. FDB מציין כתובת שנלמדה דרך הפורט, גם אם יש ציוד ביניים. LLDP מציין שכן ישיר. מקף מציין נתון חסר.',
      'Wi-Fi shows associations. FDB shows a learned forwarding path, which can include other equipment. LLDP shows a direct neighbor. A dash means unavailable.')}</small>
  </section>;
}

export default function NetworkOverview({data,l,onDevice,refresh}) {
  const [switchId,setSwitch]=useState('');
  const [scope,select]=useState('');
  const [page,go]=useState(1);
  const [query,setQuery]=useState('');
  const [filter,setFilter]=useState('all');
  const [sort,sortBy]=useState('signal');
  const root=useRef(null);
  const [view,setView]=useState('map');
  const [current,setCurrent]=useState({});
  const [target,focus]=useState({});
  const devices=data.equipment||[];
  const switches=devices.filter(d=>d.kind==='switch');
  const aps=devices.filter(d=>d.kind==='wifi');
  const main=switches.find(d=>d.id===switchId)||switches[0];
  const power=hasPower(main);
  const visibleView=(view==='poe' && !power)||(view==='wifi' && !aps.length)?'map':view;
  const names=new Map(devices.map(d=>[d.id,d.name]));
  const known=new Map(devices.filter(d=>d.mac).map(d=>[d.mac,d]));
  const rows=(data.clients||[]).map(c=>({...c,equipment:known.get(c.mac)}));
  const byPort=new Map(), stations=new Map(), uplinks=new Map();
  for (const c of rows) {
    for (const path of c.paths) {
      const k=keyOf(path.switch,path.port);
      if(!byPort.has(k)) byPort.set(k,[]);
      byPort.get(k).push(c);
      if(c.equipment && c.paths.length===1) uplinks.set(c.equipment.id,path.port);
    }
    for(const w of c.wifi) {
      if(!stations.has(w.ap)) stations.set(w.ap,[]);
      stations.get(w.ap).push(w);
    }
  }
  const weakRows=rows.filter(c=>c.wifi.some(weak));
  const paths=[
    ...aps.flatMap(a=>[[a.id,a.name],...[...new Set(a.radios.map(r=>r.band).filter(Boolean))].sort((x,y)=>x-y)
      .map(freq=>[radioKey(a.id,freq),a.name+' · '+freq+' GHz'])]),
    ...switches.flatMap(s=>[[keyOf(s.id,null),s.name],...s.ports.map(p=>[keyOf(s.id,p.port),s.name+' · '+p.port])])
  ];
  const selected=paths.some(([id])=>scope===id)?scope:'';
  function navigate(view) {
    setView(view);
    if (view==='replay' || view==='wifi') focus({});
    requestAnimationFrame(()=>root.current?.querySelector('.nm-nav [aria-pressed=true]')?.scrollIntoView?.({block:'nearest',inline:'nearest'}));
    if (root.current?.getBoundingClientRect().top<0) root.current.scrollIntoView?.({block:'start'});
  }
  function explore(view, host, port='', stamp=null) {
    navigate(view);
    focus({host,port,stamp});
  }
  function choose(id='',poor=false) {
    setQuery('');setFilter(poor?'weak':'all');select(id);go(1);
    navigate('clients');
  }
  function pick(item,sw) {
    if(sw) setSwitch(sw);
    setCurrent(item);
    navigate('map');
    if (window.innerWidth<830) requestAnimationFrame(()=>{
      const panel=root.current?.querySelector('.nm-inspect');
      if(panel && panel.getBoundingClientRect().bottom>window.innerHeight) panel.scrollIntoView?.({block:'start'});
    });
  }
  function inspect(c,w=c.wifi[0]) {
    const path=c.paths.find(p=>keyOf(p.switch,p.port)===selected)||c.paths[0];
    pick({mac:c.mac,ap:w?.ap,port:w?undefined:path?.port,from:view},path?.switch);
  }
  const faults=[],warnings=[];
  for (const d of devices) {
    const add=(group,detail,p)=>group.push({d,p,detail});
    if(d.status==='offline') add(faults,l('אין מענה','Unreachable'));
    else if(!d.stamp) add(warnings,l('אין מדידה עדכנית','No fresh reading'));
    for (const r of d.radios) if (r.busy) add(warnings,
      l('ניצול ערוץ גבוה','High channel use')+' · '+(r.band?r.band+' GHz':'#'+r.radio)+' · '+r.load+'%');
    for (const r of d.rf?.radios||[]) if (r.decision==='consider') add(warnings,
      l('יתרון מתמשך לערוץ','Sustained advantage on channel')+' '+r.suggested+' · '+r.band+' GHz · '+r.percent+'%');
    if(d.temperature!=null && d.limits?.temperature!=null && d.temperature>d.limits.temperature)
      add(warnings,l('טמפרטורה גבוהה','High temperature')+' · '+d.temperature+'°C');
    if(d.capacity>0 && d.poe_w!=null && d.limits?.poe!=null && 100*d.poe_w/d.capacity>d.limits.poe)
      add(warnings,l('ניצול PoE גבוה','High PoE usage'));
    if(d.poe_status && d.poe_status!=='ok')
      add(warnings,d.poe_status==='partial'?l('מדידת PoE חלקית','Partial PoE reading'):l('בדיקת PoE נכשלה','PoE check failed'));
    for (const p of d.ports) {
      if(p.required && !p.up) add(faults,p.admin_state===2?l('פורט נדרש מושבת','Required port disabled'):l('קישור נדרש מנותק','Required link down'),p);
      if([4,6].includes(p.poe_state)) add(faults,l('תקלת PoE','PoE fault'),p);
      if(p.errors>0) add(warnings,display(p.errors)+' '+l('שגיאות בדקה','errors/min'),p);
      if(p.load!=null && d.limits?.load!=null && p.load>d.limits.load)
        add(warnings,l('ניצול קישור גבוה','High link utilization')+' · '+p.load+'%',p);
      if(d.kind==='wifi' && p.up && p.speed_bps && p.speed_bps<1e9) add(warnings,l('קישור קווי מתחת ל־1 Gbps','Uplink below 1 Gbps'),p);
    }
  }
  const stamps=devices.map(d=>d.stamp).filter(Boolean);
  const marked=weakRows.length+warnings.length+faults.length;
  if(!devices.length) return <section className="hnm-lan"><h1>{l('תמונת מצב רשת','Network overview')}</h1>
    <p>{l('כדי להציג נתונים, הוסיפו מתג או נקודת גישה והפעילו ניטור מקומי בכרטיס ההתקן.','Add a switch or access point and enable local monitoring on its device card.')}</p></section>;
  const tabs=[['map',l('מפת רשת','Map')],['traffic',l('תעבורה','Traffic')],['clients',l('חיבורים','Connections'),rows.length],['alerts',l('התראות','Alerts'),marked]];
  if(power) tabs.splice(2,0,['poe','PoE']);
  if(!data.captured) tabs.splice(1,0,...(aps.length?[['wifi','Wi-Fi']]:[]),['replay',l('שחזור','Replay')]);
  const Arrow=l(true,false)?ArrowLeft:ArrowRight;
  return <div className="hnm-lan" ref={root}>
    <div className="nm-bar">
      <nav className="nm-nav" aria-label={l('תצוגת רשת','Network view')}>
        {tabs.map(([id,label,count])=><button key={id} data-view={id} aria-label={count==null?label:label+' '+count} aria-pressed={visibleView===id}
          onClick={()=>id==='clients'?choose():navigate(id)}>
          {label}{count!=null && <b className={id==='alerts' && marked?(faults.length?'hnm-bad':'hnm-weak'):''}>{count}</b>}
        </button>)}
      </nav>
      <div className="hnm-clock"><Clock3 size={14}/>
        {data.captured?l('צילום מצב','Snapshot'):l('מדידה אחרונה','Last reading')}
        <bdi dir="ltr">{stamps.length?time(Math.max(...stamps)):'—'}</bdi>
        {data.captured && <bdi dir="ltr">{new Date(data.stamp*1000).toLocaleDateString('en-GB')}</bdi>}
      </div>
    </div>
    {switches.length>1 && (view==='map'||view==='traffic'||view==='poe') &&
      <select className="nm-switch" aria-label={l('מתג','Switch')} value={main.id} onChange={e=>{setSwitch(e.target.value);setCurrent({});}}>
        {switches.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}
      </select>}
    {visibleView==='map' && <NetworkMap {...{main,aps,rows,byPort,current,pick,choose,l,onDevice,navigate,interval:data.interval}}
      explore={data.captured?null:explore} switches={switches}/>}
    {visibleView==='wifi' && <RadioHealth {...{aps,rows,choose,inspect,l,explore,pick,target,data,refresh}}/>}
    {visibleView==='replay' && <Replay {...{devices,l,data,explore,target,pick}}/>}
    {visibleView==='poe' && <NetworkPower key={main.id+'-'+main.ip} device={main} {...{l,byPort,pick,refresh}}/>}
    {view==='alerts' && <section className="nm-alerts">
      <div className="z-between"><h2>{l('תקלות והתראות','Faults and alerts')}</h2>
        <small>{faults.length} {l('תקלות','faults')} · {warnings.length+weakRows.length} {l('התראות','warnings')}</small></div>
      {!marked && <p className="hnm-via"><CheckCircle2 size={18}/>{l('לא זוהו חריגות בנתונים שהתקבלו','No issues detected in reported measurements')}</p>}
      {[...faults,...warnings].map(({d,p,detail},i)=><button key={i} onClick={()=>d.kind==='wifi' && d.radios.length && !data.captured?explore('wifi',d.id):d.kind==='wifi'?pick({ap:d.id}):pick({port:p?.port},d.id)}>
        <CircleAlert size={20} className={i<faults.length?'hnm-bad':'hnm-weak'}/>
        <span><strong>{detail}</strong><small><bdi>{d.name}</bdi>{p && <> · <bdi>{p.port}</bdi></>}</small></span><Arrow size={18}/>
      </button>)}
      {weakRows.map(c=>({c,w:c.wifi.filter(weak).sort((a,b)=>a.signal-b.signal)[0]}))
        .sort((a,b)=>a.w.signal-b.w.signal).map(({c,w})=><button key={c.mac} onClick={()=>inspect(c,w)}>
          <Signal className="hnm-weak"/><span><strong>{l('קליטה חלשה','Weak signal')} · <bdi>{clientName(c)}</bdi></strong>
          <small><bdi>{names.get(w.ap)}</bdi> · <bdi>{c.ip||c.mac}</bdi></small></span>
          <bdi className="hnm-weak" dir="ltr">{w.signal} dBm</bdi><Arrow size={18}/>
        </button>)}
    </section>}
    {view==='traffic' && <div className={'hnm-panels'+(aps.length && main?'':' solo')}>
      {main && <div className="hnm-area">
        <div className="z-between"><h2>{l('תעבורה לפי פורט','Traffic by port')}</h2>
          <small>{data.interval?l('ממוצע של '+data.interval+' שניות',data.interval+' second average'):l('בין שתי דגימות','Between readings')}</small>
        </div>
        <PortChart {...{device:main,byPort,choose,selected,l,onDevice}}/>
      </div>}
      {aps.length>0 && <div className="hnm-area">
        <div className="z-between"><h2>{l('נקודות גישה','Access points')}</h2><small>{l('ניצול ערוץ וחיבורים','Channel use and connections')}</small></div>
        <div className="hnm-aps">{aps.map(d=><AccessPoint key={d.id} {...{l,device:d,onDevice,choose,selected,
          uplink:uplinks.get(d.id),stations:stations.get(d.id)||[]}}/>)}</div>
      </div>}
    </div>}
    {view==='clients' && <ClientTable {...{rows,l,names,scope:selected,scopes:{list:paths,choose:select},inspect,
      filter,setFilter,query,setQuery,page,go,sort,sortBy}}/>}
  </div>;
}
