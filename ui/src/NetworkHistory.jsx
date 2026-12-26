import { useEffect, useId, useState } from 'react';
import { ArrowUpRight, Check, ChevronLeft, ChevronRight, EthernetPort, History, Signal, Wifi, Zap } from 'lucide-react';
import { api } from './api';
import RadioScan from './RadioScan';
import { band, clientName, display, radioKey, rate } from './NetworkMap';

const clock = t => new Date(t*1000).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
const title = r => r.band ? r.band+' GHz' : '#'+r.radio;
const unit = (n,suffix='') => n==null ? '—' : display(n)+suffix;
const stamp = t => new Date(t*1000).toLocaleDateString('en-GB',{day:'2-digit',month:'2-digit'})+' · '+clock(t);

function useSamples(host, hours, port, now) {
  const path='/engine/network-replay?'+new URLSearchParams({host,hours,port});
  const [entry,set]=useState(null);
  const minute=Math.floor(now/60);
  useEffect(()=>{
    let live=true;
    api(path).then(data=>{if(live) set({path,...data});})
      .catch(()=>{if(live) set({path,error:true});});
    return ()=>{live=false;};
  },[path,minute]);
  return entry?.path===path ? entry : null;
}

// Use timestamps as the x-axis. Missing readings and monitoring gaps split the trace.
function Trace({samples,read,ceiling,focus,low=0}) {
  const id=useId();
  const points=samples.map(read);
  const max=ceiling??Math.max(1,...points.filter(Number.isFinite))*1.1;
  const duration=samples.at(-1)?.stamp-samples[0]?.stamp;
  const segments=[];
  let run=[];
  for(let i=0;i<points.length;i++){
    if(!Number.isFinite(points[i]) || (i && samples[i].stamp-samples[i-1].stamp>180)) run=[];
    if(!Number.isFinite(points[i])) continue;
    if(!run.length) segments.push(run);
    const x=duration?(samples[i].stamp-samples[0].stamp)*600/duration:300;
    const y=65-60*Math.min(1,Math.max(0,(points[i]-low)/(max-low)));
    run.push([+x.toFixed(2),+y.toFixed(2)]);
  }
  return <svg className="nh-trace" viewBox="0 0 600 72" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
      <stop stopColor="currentColor" stopOpacity=".22"/><stop offset="1" stopColor="currentColor" stopOpacity=".015"/>
    </linearGradient></defs>
    <path className="nh-rule" d="M0 5H600 M0 35H600 M0 65H600"/>
    {segments.map((s,i)=>{
      const path='M'+s.join('L');
      return <g key={i}>
        {s.length>1 && <path d={path+'L'+s.at(-1)[0]+' 70H'+s[0][0]+'Z'} fill={'url(#'+id+')'}/>}
        <path d={s.length===1?path+'h0.1':path} fill="none" stroke="currentColor"
          strokeWidth={s.length===1?5:2} vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeLinecap="round"/>
      </g>;
    })}
    {focus!=null && <path stroke="var(--z-text)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" d={'M'+(focus*600)+' 0V72'}/>}
  </svg>;
}

function advice({r,shared,limit,l,threshold}) {
  if(r.busy) return l('ניצול הערוץ הגיע ל־'+threshold+'% ומעלה. בדקו בסריקת RF אם יש ערוץ פנוי יותר לפני שינוי.',
    'Channel use is at least '+threshold+'%. Check an RF scan for a quieter channel before changing it.');
  if(r.weak>0) return l('אות מתחת ל־\u2066'+limit+' dBm\u2069. השוו קליטה ליד נקודת הגישה ובמיקום הקבוע. בדקו קירות, ארונות ומיקום המכשיר.',
    'Signal below '+limit+' dBm. Compare reception near the AP and at the usual location. Check walls, cabinets and placement.');
  if(r.drops_ps>0) return l('נמדדו השמטות. בדקו אם הן חוזרות בזמן עומס או כשעוצמת האות יורדת.',
    'Drops observed. Check whether they recur during high use or low signal.');
  if(shared) return l('ערוץ זה משמש גם נקודת גישה נוספת. בדקו חפיפה בסריקת RF אם יש האטה.',
    'Another AP uses this channel. Check overlap with an RF scan if speeds fall.');
  if(r.load==null || !r.measured) return l('אין מספיק מדידות לקביעת איכות הקליטה.','Not enough measurements to assess reception.');
  return l('לא זוהה עומס גבוה או אות חלש במדידה זו.','No high usage or weak signal in this reading.');
}

function RadioPanel({ap,r,aps,history,l,choose,threshold,explore,stations,inspect}) {
  const samples=history?.samples||[];
  const read=s=>s.radios.find(x=>x.radio===r.radio && x.band===r.band)?.load;
  const shared=r.band && r.channel && aps.some(a=>a.id!==ap.id && a.radios.some(other=>
    other.band===r.band && String(other.channel)===String(r.channel)));
  const loads=samples.map(read).filter(Number.isFinite);
  const limit=ap.limits?.rssi??-75;
  const quality=r.busy||r.weak>0||r.drops_ps>0;
  const highest=r.drops_ps>0 && stations.filter(({w})=>band(w.mhz)===r.band && w.drops_ps>0)
    .sort((a,b)=>b.w.drops_ps-a.w.drops_ps)[0];
  const stats=[[l('לקוחות','Clients'),r.clients??'—'],[l('חציון קליטה','Median signal'),unit(r.median,' dBm')],
    [l('אות חלש','Weak signal'),r.weak==null?'—':r.weak+' / '+r.measured],[l('השמטות לשנייה','Drops per second'),unit(r.drops_ps)]];
  return <article className="nh-radio" data-band={r.band}>
    <div className="nh-row">
      <div><h2 dir="ltr">{title(r)}</h2>
        <small className="nh-frequency"><span>{l('ערוץ','Channel')} <bdi>{r.channel||'—'}</bdi></span>
          {r.mhz && <> · <bdi dir="ltr">{r.mhz} MHz</bdi></>}</small>
      </div>
      <div className="nh-percent" data-warn={!!r.busy}><strong dir="ltr">{unit(r.load,'%')}</strong><small>{l('ניצול ערוץ','Channel use')}</small></div>
    </div>
    <button className="nh-chart-link" onClick={()=>explore('replay',ap.id)} aria-label={l('שחזור ניצול','Replay utilization')+' '+title(r)}>
      <Trace {...{samples,read}} ceiling={100}/>
      <span>{history?.error?l('ההיסטוריה אינה זמינה','History unavailable'):loads.length>1?
        <><bdi dir="ltr">{clock(samples[0].stamp)} – {clock(samples.at(-1).stamp)}</bdi>
          <bdi>{l('שיא','Peak')} {Math.max(...loads)}%</bdi></>:l('אוסף מדידות למגמה','Collecting trend data')}<History size={14}/></span>
    </button>
    <div className="nh-figures">{stats.map(([k,v])=><div key={k}><small>{k}</small><bdi dir="ltr">{v}</bdi></div>)}</div>
    <div className="nh-advice" data-warn={!!quality}>
      {quality||shared?<Signal size={16}/>:r.load!=null && r.measured>0?<Check size={16}/>:<Wifi size={16}/>}
      <span>{advice({r,shared,limit,l,threshold})}</span>
    </div>
    {highest && <button className="nh-text-link nh-drops" onClick={()=>inspect(highest.c,highest.w)}>
      <small>{l('הכי הרבה השמטות לשנייה','Most drops per second')}</small>
      <bdi>{clientName(highest.c)}</bdi><bdi dir="ltr">{unit(highest.w.drops_ps)}</bdi><ArrowUpRight size={15}/>
    </button>}
    {r.band && <button className="nh-text-link" onClick={()=>choose(radioKey(ap.id,r.band))}>
      {l('מכשירים בתדר','Clients on')} <bdi dir="ltr">{title(r)}</bdi><ArrowUpRight size={15}/>
    </button>}
  </article>;
}

export function RadioHealth({aps,rows,choose,inspect,l,explore,pick,target,data,refresh}) {
  const ap=aps.find(a=>a.id===target.host)||aps[0];
  const history=useSamples(ap.id,1,'',data.stamp);
  const stations=rows.flatMap(c=>c.wifi.filter(w=>w.ap===ap.id).map(w=>({c,w})));
  const measured=stations.filter(({w})=>w.signal!=null)
    .sort((a,b)=>a.w.signal-b.w.signal);
  const weak=measured.filter(({w})=>w.weak);
  const radios=[...ap.radios].sort((a,b)=>a.band-b.band);
  return <section className="nh-view">
    <div className="nh-row">
      <div className="nh-picker" role="group" aria-label={l('נקודת גישה','Access point')}>
        {aps.map(a=><button key={a.id} onClick={()=>explore('wifi',a.id)} aria-pressed={a.id===ap.id}>
          <bdi>{a.name}</bdi>{(a.radios.some(r=>r.busy||r.weak>0)) && <i/>}</button>)}
      </div>
      <button className="nh-text-link" onClick={()=>pick({ap:ap.id},ap.route?.switch)}>
        <Wifi size={16}/>{l('במפה','Show on map')}</button>
    </div>
    {ap.rf && <RadioScan key={ap.id+'-'+ap.ip} {...{ap,data,l,refresh}}/>}
    {!radios.length?<p>{ap.status==='offline'?l('נקודת הגישה אינה זמינה','Access point offline'):
      l('לא התקבלו מדידות רדיו.','No radio measurements received.')}</p>:
      <div className="nh-radios">{radios.map(r=><RadioPanel key={r.radio} threshold={data.busy_channel??70}
        {...{ap,r,aps,history,l,choose,explore,stations,inspect}}/>)}</div>}
    <div className="nh-row"><h2>{l('קליטה לפי מכשיר','Reception by device')}</h2>
      <button className="nh-text-link" onClick={()=>choose(ap.id,weak.length>0)}>
        {weak.length?weak.length+' '+l('עם אות חלש','weak signals'):l('כל החיבורים','All connections')}<ArrowUpRight size={16}/>
      </button>
    </div>
    <div className="nh-stations">
      {measured.slice(0,5).map(({c,w})=><button key={c.mac} onClick={()=>inspect(c,w)} data-warn={w.weak}>
        <span><bdi>{clientName(c)}</bdi><small dir="ltr">{w.mhz? w.mhz+' MHz':'—'} · {band(w.mhz)?band(w.mhz)+' GHz':'—'}</small></span>
        <span className="nh-strength" dir="ltr"><i style={{width:Math.min(100,Math.max(2,(100+w.signal)*100/70))+'%'}}/></span>
        <bdi dir="ltr">{w.signal} dBm</bdi><ArrowUpRight size={15}/>
      </button>)}
      {!measured.length && <small>{l('אין נתוני עוצמת אות ללקוחות.','Station signal levels unavailable.')}</small>}
    </div>
    <small className="nh-note">{l('קליטה חלשה נמדדת מול הסף שהוגדר לנקודה. זיהוי חסימה או מקור הפרעה דורש בדיקה במקום או סריקת RF.',
      'Signal uses the AP threshold. Identifying obstructions or interference sources requires an on-site check or an RF scan.')}</small>
  </section>;
}

const eventNames={
  online:['התקן חזר לרשת','Device back online'],offline:['התקן לא זמין','Device offline'],
  link_up:['קישור חזר','Link up'],link_down:['קישור נפל','Link down'],
  power_lost:['הספק ירד לאפס','Power fell to zero'],power_back:['חזרה של הספק','Power resumed'],
  channel:['שינוי ערוץ','Channel changed'],busy:['עומס מתמשך','Sustained channel use'],
  errors:['שגיאות בפורט','Port errors'],weak:['זוהתה קליטה חלשה','Weak signal detected']
};

function SampleView({device,devices,port,samples,at,select,l}) {
  const i=at==null?samples.length-1:samples.reduce((best,s,j)=>Math.abs(s.stamp-at)<Math.abs(samples[best].stamp-at)?j:best,0);
  const s=samples[i], first=samples[0].stamp, last=samples.at(-1).stamp;
  const focus=last>first?(s.stamp-first)/(last-first):.5;
  const ap=device.kind==='wifi';
  const upstream=devices.find(d=>d.id===s.route?.switch);
  const wire=s.link||s.uplink;
  const endpoint=ap?device:devices.find(d=>d.id===wire?.ap);
  const down=wire?.up===0, off=s.status==='offline';
  const missing=(!s.measured || (port && !wire)) && !off;
  const stalePath=s.route?.previous||wire?.previous;
  const prior=samples[i-1];
  const previous=prior && s.stamp-prior.stamp<=180 && (!ap || (s.route?.switch===prior.route?.switch &&
    s.route?.port===prior.route?.port)) && (prior.link||prior.uplink);
  const hint=down && previous?.up===1 ?
    wire.watts===0 && previous.watts>0 ? l('הקישור נפל וההספק ירד לאפס באותה מדידה. בדקו את הזנת ה־PoE והכבל.',
      'The link went down and power fell to zero in the same reading. Check the PoE feed and cable.') :
    wire.watts>0?l('הקישור נפל והפורט עדיין מספק חשמל. בדקו את חיבור הנתונים ואת ההתקן.',
      'The link went down while the port still supplied power. Check the data connection and device.') : null : null;
  const lines=[];
  const add=(label,read,suffix='',ceiling,low,tone)=>{
    if(samples.some(sample=>read(sample)!=null)) lines.push({label,read,suffix,ceiling,low,tone});
  };
  if(port || ap){
    add('PoE',x=>(x.link||x.uplink)?.watts,' W');
    add(l('קישור','Link'),x=>(x.link||x.uplink)?.up,'',1,0,'muted');
    add(l('שגיאות בדקה','Errors/min'),x=>(x.link||x.uplink)?.errors,'',undefined,0,'warn');
    if(port) add(l('ניצול','Use'),x=>x.link?.load,'%',100,0,'other');
  }else{
    add('PoE',x=>x.poe_w,' W');
    add(l('פורטים פעילים','Active ports'),x=>x.active);
  }
  if(ap){
    const radios=new Map();
    for(const sample of samples) for(const r of sample.radios) radios.set(r.radio+'-'+r.band,r);
    for(const r of radios.values()) {
      const radio=x=>x.radios.find(y=>y.radio===r.radio && y.band===r.band);
      add(title(r),x=>radio(x)?.load,'%',100,0,r.band===5?'other':r.band===6?'warn':'');
      if(samples.some(x=>radio(x)?.drops_ps>0))
        add(l('השמטות/שנ׳','Drops/s')+' · '+title(r),x=>radio(x)?.drops_ps,'',undefined,0,'warn');
    }
    add(l('לקוחות','Clients'),x=>x.radios.length && x.radios.every(r=>r.clients!=null)?x.radios.reduce((n,r)=>n+r.clients,0):null);
    add(l('אות חלש','Weak signal'),x=>x.radios.some(r=>r.weak!=null)?x.radios.reduce((n,r)=>n+(r.weak||0),0):null,'',undefined,0,'warn');
  }
  if(!lines.length) add(l('טמפרטורה','Temperature'),x=>x.temperature,'°C');
  const label=off?l('ללא מענה','Offline'):missing?l('חסרה מדידה','Reading unavailable'):
    down?l('אין קישור','No link'):s.status==='online'?l('זמין','Online'):l('מצב לא ידוע','Unknown');
  return <section className="nh-record">
    <div className="nh-row" aria-live="polite"><div>
      <small>{l('מדידה היסטורית','Historical sample')} · <bdi dir="ltr">{stamp(s.stamp)}</bdi></small>
      <h2><bdi>{device.name}</bdi>{port && <bdi> · {port}</bdi>}</h2>
    </div><strong data-warn={off||down||missing}>{label}</strong></div>
    {(wire||ap||port) && <div className="nh-route" data-down={off||down}>
      <div><EthernetPort size={23}/><bdi>{ap?upstream?.name||'—':device.name}</bdi>
        <small>{stalePath?l('נתיב קודם','Previous path'):s.route?.via||''}</small></div>
      <div><bdi>{s.route?.port||port||'—'}</bdi><i/>
        <small dir="ltr">{down?l('אין קישור','Link down'):rate(wire?.speed_bps)}</small></div>
      <div>{endpoint?<Wifi size={23}/>:<Zap size={23}/>}<bdi>{endpoint?.name||unit(wire?.watts,' W')}</bdi>
        <small dir="ltr">{endpoint?unit(wire?.watts,' W'):'PoE'}</small></div>
    </div>}
    {hint && <div className="nh-advice" data-warn="true"><EthernetPort size={16}/><span>{hint}</span></div>}
    {s.radios.length>0 && <div className="nh-channels">
      {s.radios.map(r=><small key={r.radio}><bdi dir="ltr">{title(r)}</bdi> · {l('ערוץ','Ch.')} {r.channel||'—'} · <bdi dir="ltr">{unit(r.median,' dBm')}</bdi></small>)}
    </div>}
    <div className="nh-scrub" dir="ltr">
      {lines.map(({label,read,suffix,ceiling,low,tone})=><div className="nh-line" key={label} data-tone={tone}>
        <span><small>{label}</small><bdi>{ceiling===1?read(s)==null?'—':read(s)?l('פעיל','Up'):l('מנותק','Down'):unit(read(s),suffix)}</bdi></span>
        <Trace {...{samples,read,ceiling,low,focus}}/>
      </div>)}
      {lines.length>0 && <input className="nh-position" type="range" aria-label={l('זמן השחזור','Replay time')}
        aria-valuetext={stamp(s.stamp)} min={first} max={last} step="1" value={s.stamp} disabled={first===last}
        onKeyDown={e=>{if(['ArrowLeft','ArrowRight'].includes(e.key)){
          e.preventDefault();select(samples[i+(e.key==='ArrowLeft'?-1:1)]?.stamp??s.stamp);
        }}} onChange={e=>select(Number(e.target.value))}/>}
    </div>
    <div className="nh-step" dir="ltr">
      <button disabled={!i} aria-label={l('מדידה קודמת','Previous sample')} onClick={()=>select(samples[i-1].stamp)}><ChevronLeft size={18}/></button>
      <small>{clock(first)}</small><bdi>{clock(s.stamp)}</bdi><small>{clock(last)}</small>
      <button disabled={i===samples.length-1} aria-label={l('מדידה הבאה','Next sample')} onClick={()=>select(samples[i+1].stamp)}><ChevronRight size={18}/></button>
    </div>
    <small className="nh-note">{samples.length===1?l('מדידה ראשונה נשמרה. המגמה תופיע עם המדידות הבאות.','First reading saved. More samples will form the trend.'):
      l('מדידות מקומיות · פער בגרף מציין נתונים חסרים','Local samples · gaps indicate missing data')}</small>
  </section>;
}

export function Replay({devices,l,data,target,pick}) {
  const events=data.changes||[];
  const [selection,set]=useState(target.host?target:events[0]||{});
  const [hours,windowSize]=useState(selection.stamp?24:6);
  const device=devices.find(d=>d.id===selection.host)||devices[0];
  const port=selection.port||'';
  const info=useSamples(device.id,hours,port,data.stamp);
  const ports=[...new Set([...device.ports.map(p=>p.port),...(info?.ports||[]),...(port?[port]:[])])];
  const samples=info?.samples||[];
  const time=selection.stamp;
  return <section className="nh-view">
    <div className="nh-controls">
      <select value={device.id} aria-label={l('התקן לשחזור','Replay device')} onChange={e=>set({host:e.target.value})}>
        {devices.map(d=><option key={d.id} value={d.id}>{d.name}</option>)}
      </select>
      {device.kind==='switch' && <select aria-label={l('פורט לשחזור','Replay port')} value={port} onChange={e=>set({host:device.id,port:e.target.value})}>
        <option value="">{l('כל הפורטים','All ports')}</option>{ports.map(p=><option key={p}>{p}</option>)}
      </select>}
      <div className="nh-picker" dir="ltr">{[1,6,24].map(h=>
        <button key={h} aria-pressed={hours===h} onClick={()=>{windowSize(h);set({host:device.id,port});}}>{h}h</button>)}</div>
      <button className="nh-text-link" onClick={()=>device.kind==='wifi'?pick({ap:device.id},device.route?.switch):pick({port},device.id)}>
        {l('למפה החיה','Live map')}<ArrowUpRight size={15}/></button>
    </div>
    <div className="nh-playback">
      {!samples.length?<div className="nh-empty"><History size={23}/>{!info?l('טוען מדידות…','Loading readings…'):
        info.error?l('לא ניתן לטעון היסטוריה','History unavailable'):l('עדיין אין מדידות בטווח הזה. האיסוף מתחיל לאחר העדכון.','No readings in this window yet. Recording starts after the update.')}</div>:
        <SampleView {...{device,devices,port,samples,l}} at={time} select={t=>set({host:device.id,port,stamp:t})}/>}
      <aside>
        <h2>{l('אירועי רשת','Network events')}</h2><small>{l('כל הציוד · 24 שעות אחרונות','All equipment · last 24 hours')}</small>
        {!events.length && <p>{l('טרם זוהו שינויים במדידות שנשמרו.','No changes detected in saved readings yet.')}</p>}
        <div className="nh-events">{events.map((e,index)=>{
          const d=devices.find(x=>x.id===e.host);
          const detail=[e.port,e.band && e.band+' GHz',e.old && e.old+' → '+e.new].filter(Boolean).join(' · ');
          return <button key={index} aria-pressed={time===e.stamp&&device.id===e.host&&port===(e.port||'')}
            onClick={()=>{windowSize(24);set(e);}}>
            <span>{eventNames[e.code]?l(...eventNames[e.code]):e.code}<small><bdi>{d?.name}</bdi>{detail && <bdi dir="ltr"> · {detail}</bdi>}</small></span>
            <small dir="ltr">{clock(e.stamp)}</small>
          </button>;
        })}</div>
      </aside>
    </div>
  </section>;
}
