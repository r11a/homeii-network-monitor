import { useState } from 'react';
import SwitchControl from './SwitchControl';
import { ArrowDownLeft, ArrowUpRight, ArrowLeft, ArrowRight, X, History, Wifi, EthernetPort } from 'lucide-react';

export const display = n => n == null ? '—' : String(Number(n.toFixed(2)));
export const poeLabel = (state,l) => [null,l('כבוי','Disabled'),l('מחפש','Searching'),l('מספק מתח','Delivering power'),
  l('תקלה','Fault'),l('מצב בדיקה','Test'),l('תקלה אחרת','Other fault')][state];
export const hasPower = d => d?.poe_model || d?.poe_w!=null || d?.ports.some(p=>p.watts!=null || p.poe_state || p.poe_enabled!=null);
export const rate = n => n == null ? '—' : n >= 1e9 ? display(n/1e9)+' Gbps' :
  n >= 1e6 ? display(n/1e6)+' Mbps' : n >= 1000 ? display(n/1000)+' Kbps' : display(n)+' bps';
export const band = mhz => mhz >= 5925 && mhz <= 7125 ? 6 : mhz >= 4900 && mhz < 5925 ? 5 : mhz >= 2400 && mhz < 2500 ? 2.4 : null;
export const keyOf = (id, port) => JSON.stringify([id,port]);
export const radioKey = (id, frequency) => JSON.stringify(['wifi',id,frequency]);
export const countRadio = ap => ap.radios.length && ap.radios.every(r=>r.clients!=null) ?
  ap.radios.reduce((sum,r)=>sum+r.clients,0) : null;
export const sumPorts = (d,field) => d.ports.length && d.ports.every(p=>p[field]!=null) ?
  d.ports.reduce((s,p)=>s+p[field],0) : null;
export const clientName = c => c.name||c.vendor||c.ip||c.mac;

function RadioNode({ap, clients, pick, current, l, choose, explore}) {
  const total=countRadio(ap)??(clients.length||null);
  const radius=44;
  const dots=clients.slice(0,48);
  const focus=current.ap===ap.id;
  const open=()=>focus && !current.mac?choose(ap.id):pick({ap:ap.id});
  return <div className="nm-node">
    <div className="nm-orbit" dir="ltr">
      <button className="nm-disk" aria-label={ap.name} aria-pressed={focus && !current.mac}
        onClick={open} data-online={ap.aruba?ap.status==='online':!!ap.stamp && ap.status!=='offline'}><i/></button>
      {dots.map(({w,c},i)=>{
        const a=2*Math.PI*i/dots.length-Math.PI/2;
        const label=clientName(c)+' · '+(w.signal==null?'—':w.signal+' dBm');
        return <button key={c.mac} className="nm-dot" data-freq={w.weak?'weak':band(w.mhz)}
          style={{left:(50+radius*Math.cos(a))+'%',top:(50+radius*Math.sin(a))+'%'}}
          aria-pressed={current.mac===c.mac && focus} aria-label={label} onClick={()=>pick({ap:ap.id,mac:focus && current.mac===c.mac?null:c.mac})}>
          <span/><bdi>{label}</bdi>
        </button>;
      })}
    </div>
    <button className="nm-node-name" onClick={open}>
      <bdi>{ap.name}</bdi><small dir={l('rtl','ltr')}>{ap.status==='offline'?l('מנותק','Offline'):total==null?
        ap.aruba && ap.status==='online'?l('זמין','Online'):l('ללא מדידה','No reading'):total+' '+l('חיבורים','connections')}</small>
    </button>
    {explore && ap.radios.length>0 && <button className="nh-bands" dir="ltr"
      aria-label={'Wi-Fi · '+ap.name} onClick={()=>explore('wifi',ap.id)}>
      {[...ap.radios].sort((a,b)=>a.band-b.band).map(r=>
        <span key={r.radio} data-band={r.band} data-hot={r.busy}><i/>{r.band||'#'+r.radio} <b>{r.load==null?'—':r.load+'%'}</b></span>)}
    </button>}
    {clients.length>dots.length && <button className="nm-more" onClick={()=>choose(ap.id)}>
      +{clients.length-dots.length} {l('ברשימה','in list')}</button>}
  </div>;
}

function Traffic({ports,onPick,l,hover,over}) {
  const max=Math.max(1,...ports.flatMap(p=>[p.in_bps||0,p.out_bps||0]));
  return <div className="nm-histogram" dir="ltr">
    {ports.map((p,i)=><button key={p.port} onClick={()=>onPick(p.port)} dir="ltr"
      onMouseEnter={()=>over(i)} onMouseLeave={()=>over(-1)} onFocus={()=>over(i)} onBlur={()=>over(-1)}
      data-highlight={hover===i}
      aria-label={l('פירוט פורט','Inspect port')+' '+p.port}>
      <span>{[p.in_bps,p.out_bps].map((n,j)=><i key={j} style={{height:(n||0)*100/max+'%',minHeight:n>0?3:0}}/>)}</span>
      <b>{i+1}</b>
    </button>)}
  </div>;
}

function Metric({label,value}) {
  if(value==null || value==='') return null;
  return <div className="nm-metric"><small>{label}</small><bdi>{value}</bdi></div>;
}

function ArubaDetails({device,l}) {
  const {family,features,identity,snmp,cloud_snmp}=device.aruba;
  const labels={
    ports:l('מצב קישור','Link status'), admin:l('מצב מנהלי','Admin state'), traffic:l('תעבורה','Traffic'),
    poe:l('מצב הזנה','PoE status'), poeAdmin:l('הגדרת הזנה','PoE admin state'), watts:l('הספק לפורט','Port watts'), total:l('הספק כולל','Total power'),
    neighbors:l('שכנים','Neighbors'), forwarding:l('כתובות שנלמדו','Learned addresses'),
    channels:l('ערוצים','Channels'), utilization:l('עומס רדיו','Radio use'), clients:l('לקוחות','Clients'), noise:l('רעש','Noise floor')
  };
  return <details className="nm-aruba" key={device.id}>
    <summary><bdi>{family==='Aruba'?'Aruba':'Aruba '+family}</bdi> · {l('יכולות מקומיות','Local capabilities')}</summary>
    <div className="nm-lines">
      {identity && <Metric label={l('מקור הדגם','Model source')} value={identity==='network_hint'?l('זיהוי משוער','Inferred'):identity}/>}
      <Metric label={l('חיבור מקומי','Local connection')} value={snmp?'SNMP':device.status==='online'?'ICMP':l('אין מדידה','No reading')}/>
      {Object.entries(features).map(([id,via])=><Metric key={id} label={labels[id]} value={via==='LLDP' && id!=='neighbors'?l('דרך המתג','Via switch'):via}/>)}
      <Metric label={l('הרשאות HNM','HNM access')} value={device.aruba.read_only===false?l('שליטה בפורטים מאושרים','Approved ports only'):l('קריאה בלבד','Read only')}/>
    </div>
    {cloud_snmp && !snmp && <small>{l('בניהול Instant On ניתן להפעיל SNMPv2 לקריאה מקומית בקושחה נתמכת.','With Instant On management, enable local read-only SNMPv2 on supported firmware.')}</small>}
    {device.kind==='wifi' && !device.radios.length && <small>{l('אין דיווח רדיו ישיר. מדידות הפורט אינן מעידות על איכות הקליטה.','No direct radio data. Port measurements do not indicate Wi-Fi quality.')}</small>}
  </details>;
}

function RadioUsage({ap,r,show,l}) {
  const title=r.band?r.band+' GHz':'#'+r.radio;
  const details=<>
    <span className="z-between"><strong dir="ltr">{title}</strong><small>{l('ערוץ','Channel')} {r.channel||'—'} · {r.clients??'—'} {l('לקוחות','clients')}</small></span>
    <span className="nm-load"><i><i style={{width:(r.load||0)+'%'}}/></i><bdi dir="ltr">{r.load!=null?r.load+'%':'—'}</bdi></span>
  </>;
  return r.band?<button className="nm-band" data-band={r.band} onClick={()=>show(radioKey(ap.id,r.band))}>
    {details}
  </button>:<div className="nm-band">{details}</div>;
}

function Inspector({main,ap,port,client,connections,select,show,l,onDevice,clear,interval,hover,over,from,navigate,explore,switches}) {
  const source=ap||main;
  const wireless=client?.wifi.find(w=>w.ap===ap?.id);
  const preview=!client && !ap && !port && main.ports[hover];
  const selected=port||preview||(ap && (ap.ports.find(p=>p.up)||ap.ports[0]));
  const uplink=ap?.aruba?.uplink;
  const viaSwitch=!client && !port && uplink?.in_bps!=null && uplink.out_bps!=null && selected?.in_bps==null;
  const incoming=client?wireless?.received_bps:viaSwitch?uplink.out_bps:selected?selected.in_bps:sumPorts(source,'in_bps');
  const outgoing=client?wireless?.sent_bps:viaSwitch?uplink.in_bps:selected?selected.out_bps:sumPorts(source,'out_bps');
  const volume=port && incoming!=null && outgoing!=null?incoming+outgoing:0;
  const summary=!client && !port && !ap && source.ports.length>0;
  const title=client?clientName(client):port?port.port:preview?preview.port:summary?l('תעבורת המתג','Switch traffic'):source.name;
  const caption=client?client.ip||client.mac:port?main.name:preview?(preview.up?rate(preview.speed_bps):l('אין קישור','Link down')):
    summary?(interval?l('ממוצע של '+interval+' שניות',interval+' second average'):l('בין שתי דגימות','Between readings')):source.ip;
  const category=client?(wireless?'Wi-Fi':l('כתובת שנלמדה','Learned address')):port?
    l('פורט','Port')+' '+(main.ports.indexOf(port)+1):ap?l('נקודת גישה','Access point'):l('מתג','Switch');
  const parts=client?[category,client.vendor!==title && client.vendor]:port?
    [category,port.up?rate(port.speed_bps):l('אין קישור','Link down')]:[summary?null:category,source.model,
      source.temperature!=null && source.temperature+'°C',source.status==='offline'?l('מנותק','Offline'):!source.stamp?
        source.aruba && source.status==='online'?l('זמין','Online'):l('ללא מדידה','No reading'):''];
  const scope=ap?.id||(port?keyOf(main.id,port.port):keyOf(main.id,null));
  const count=connections.length;
  const cta=l('הצגת חיבורים','See connections');
  const Arrow=l(true,false)?ArrowLeft:ArrowRight;
  const route=ap?.route;
  const upstream=switches.find(s=>s.id===route?.switch);
  const link=upstream?.ports.find(p=>p.port===route.port);
  return <section className="nm-inspect" aria-live="polite" aria-label={l('פרטי הבחירה','Selection details')}>
    <div className="nm-heading">
      <small>{parts.filter(Boolean).map((part,i)=><span key={i}>{i>0 && ' · '}<bdi>{part}</bdi></span>)}</small>
      {(client||port||(ap && main)) && <button className="nm-close" aria-label={l('חזרה לציוד','Back to equipment')} onClick={clear}><X size={18}/></button>}
      <h2><bdi>{title}</bdi></h2>
      <small><bdi>{caption}</bdi></small>
    </div>
    {!client && !port && source.aruba && <ArubaDetails device={source} l={l}/>}
    {explore && <div className="nh-actions">
      {upstream && link && <button onClick={()=>select({port:link.port},upstream.id)}>
        <EthernetPort size={15}/><bdi>{upstream.name} · {link.port}</bdi>
        <small dir="ltr">{route.via}{link.watts!=null && route.via==='LLDP' && (!ap.aruba || uplink)?' · '+display(link.watts)+' W':''}</small>
      </button>}
      {ap && <button onClick={()=>explore('wifi',ap.id)}><Wifi size={15}/>{l('איכות Wi-Fi','Wi-Fi quality')}</button>}
      <button onClick={()=>explore('replay',source.id,port?.port)}><History size={15}/>{l('שחזור','Replay')} · {ap?'AP':port?port.port:l('מתג','Switch')}</button>
    </div>}
    {viaSwitch && <small>{l('תעבורת הפורט מנקודת המבט של נקודת הגישה','Switch port traffic from the AP perspective')}</small>}
    {(!client || wireless) && <div className="nm-rates">
      <div><small><ArrowDownLeft size={16}/>{wireless?'RX':l('נכנס','Inbound')}</small><bdi dir="ltr">{rate(incoming)}</bdi></div>
      <div><small><ArrowUpRight size={16}/>{wireless?'TX':l('יוצא','Outbound')}</small><bdi dir="ltr">{rate(outgoing)}</bdi></div>
    </div>}
    {volume>0 && <div className="nm-flow" aria-hidden="true">
      <i style={{flex:incoming}}/><i style={{flex:outgoing}}/>
    </div>}
    {client ? <>
      {wireless && <div className="nm-signal" data-weak={wireless.weak}>
        <div className="z-between"><small>{wireless.weak?l('קליטה חלשה','Weak signal'):l('עוצמת קליטה','Signal')}</small>
          <bdi dir="ltr">{wireless.signal!=null?wireless.signal+' dBm':'—'}</bdi>
        </div>
        {wireless.signal!=null && <div dir="ltr" className="nm-spectrum">{Array.from({length:32},(_,i)=>
          <i key={i} style={{height:7+i*.6}} className={wireless.signal>=-100+i*2?'filled':''}/>)}</div>}
      </div>}
      <div className="nm-lines">
        <Metric label="MAC" value={client.mac.toUpperCase()}/>
        {wireless && <>
          <Metric label={l('חיבור','Connected via')} value={ap.name+' · '+(band(wireless.mhz)||'—')+' GHz'}/>
          <Metric label={l('קצב קישור','Link rate')+' TX / RX'} value={(wireless.tx??'—')+' / '+(wireless.rx??'—')+' Mbps'}/>
          <Metric label="VLAN" value={wireless.vlan}/>
          <Metric label={l('השמטות לשנייה','Drops per second')} value={display(wireless.drops_ps)}/>
        </>}
        {client.paths.map(p=><Metric key={keyOf(p.switch,p.port)} label={p.via} value={p.port}/>)}
      </div>
    </>:port ? <>
      <div className="nm-lines">
        <Metric label={l('ניצול קישור','Link utilization')} value={port.load==null?'—':port.load+'%'}/>
        <Metric label={l('שגיאות בדקה','Errors per minute')} value={display(port.errors)}/>
        {port.admin_state && <Metric label={l('מצב מנהלי','Admin state')} value={[null,l('מופעל','Enabled'),l('מושבת','Disabled'),l('בבדיקה','Testing')][port.admin_state]}/>}
        {port.poe_enabled!=null && <Metric label={l('הגדרת הזנה','PoE admin state')} value={port.poe_enabled?l('מופעלת','Enabled'):l('מושבתת','Disabled')}/>}
        <Metric label="PoE" value={port.watts!=null?port.watts+' W':poeLabel(port.poe_state,l) || (main.poe_count && port.slot>main.poe_count?l('ללא PoE','No PoE'):l('ללא מדידה','No reading'))}/>
        {main.aruba && !port.control && <Metric label={l('שליטה בפורט','Port control')} value={l('בממשק המתג','In switch management')}/>}
        <Metric label={l('כתובות שנצפו','Observed addresses')} value={count}/>
      </div>
      {port.control?.length>0 && <SwitchControl key={JSON.stringify([main.id,main.ip,port.port])} {...{main,port,l}}/>}
      <div className="nm-peers">{[...connections].sort((a,b)=>Number(!!b.equipment)-Number(!!a.equipment)).slice(0,3).map(c=>
        <button key={c.mac} onClick={()=>select(c.equipment?.kind==='wifi'?{ap:c.equipment.id}:{mac:c.mac,ap:c.wifi[0]?.ap,port:port.port})}>
          <bdi>{clientName(c)}</bdi><Arrow size={15}/>
        </button>)}</div>
    </>:ap ? <>
      <div className="nm-lines">{[...ap.radios].sort((a,b)=>a.band-b.band).map(r=>
        <RadioUsage key={r.radio} {...{ap,r,show,l}}/>)}</div>
      <small>{ap.radios.length>0 && l('ניצול ערוץ · ','Channel use · ')}{l('קישור קווי','Ethernet')} <bdi dir="ltr">{selected?.up?rate(selected.speed_bps):rate(uplink?.speed_bps)}</bdi></small>
      {uplink?.poe_state && <Metric label="PoE" value={poeLabel(uplink.poe_state,l)}/>}
    </>:<>
      {source.ports.length>0 && source.ports.length<=24 && <Traffic ports={source.ports} onPick={name=>{over(-1);select({port:name});}} {...{l,hover,over}}/>}
      <div className="nm-lines">
        <Metric label={l('פורטים פעילים','Active ports')} value={source.ports.length?source.ports.filter(p=>p.up).length+' / '+source.ports.length:'—'}/>
        <Metric label={l('כתובות דרך המתג','Addresses via switch')} value={count||'—'}/>
        <Metric label={l('גרסת קושחה','Firmware')} value={source.firmware}/>
        {hasPower(source) ? <button className="nm-metric nm-power-link" onClick={()=>navigate('poe')}>
          <small>PoE</small><bdi dir="ltr">{source.poe_w!=null?source.poe_w+(source.capacity?' / '+source.capacity:'')+' W':l('פרטי הספק','Power details')} <Arrow size={14}/></bdi>
        </button>:<Metric label="PoE" value={source.poe_w==null?l('לא דווח','Unavailable'):source.poe_w+' W'}/>}
      </div>
    </>}
    <div className="nm-actions">
      {client?<button className="nm-action" onClick={from==='wifi' && ap?()=>explore('wifi',ap.id):from?()=>navigate(from):clear}>
        {from==='clients'?l('חזרה לרשימה','Back to list'):from==='wifi'?l('חזרה לאיכות Wi-Fi','Back to Wi-Fi quality'):from==='alerts'?l('חזרה להתראות','Back to alerts'):l('חזרה לחיבור','Back to connection')}<Arrow/>
      </button>:
        <button className="nm-action" onClick={()=>show(scope)}>{cta} <Arrow size={17}/></button>}
      {!client && !port && onDevice && <button className="nm-quiet" onClick={()=>onDevice(source.id)}>{l('כרטיס התקן','Device details')}</button>}
    </div>
  </section>;
}
export default function NetworkMap({main,aps,rows,byPort,current,pick,choose,l,onDevice,navigate,interval,explore,switches=[]}) {
  const [hover,over]=useState(-1);
  const ports=main?.ports||[];
  const ap=aps.find(a=>a.id===current.ap) || (!main?aps[0]:null);
  const port=ports.find(p=>p.port===current.port);
  const client=rows.find(c=>c.mac===current.mac);
  const selected=port?byPort.get(keyOf(main.id,port.port))||[]:
    rows.filter(c=>c.paths.some(p=>p.switch===main?.id));
  const nodes=aps.map(device=>{
    const paths=rows.find(c=>c.mac===device.mac)?.paths||[];
    const direct=paths.filter(p=>p.via==='LLDP');
    const route=device.route || (direct.length===1?direct[0]:paths.length===1?paths[0]:null);
    const idx=route && route.switch===main?.id?ports.findIndex(p=>p.port===route.port):-1;
    const clients=rows.flatMap(c=>c.wifi.filter(w=>w.ap===device.id).map(w=>({c,w}))).sort((a,b)=>Number(b.w.weak)-Number(a.w.weak));
    return {device,idx,route,clients};
  }).sort((a,b)=>a.idx-b.idx);
  const highlight=hover>=0?hover:port?ports.indexOf(port):nodes.find(n=>n.device===ap)?.idx;
  const back=()=>pick(client?(current.port?{port:current.port}:ap?{ap:ap.id}:{}):{});
  const simple=nodes.length<=3 && ports.length<=12;
  return <div className="nm-layout">
    <div className={'nm-map'+(simple?'':' nm-large')}>
      {main && <div className="nm-head">
        <button onClick={()=>ap||port||client?pick({}):navigate('traffic')} aria-pressed={!ap && !port && !client} className="nm-title">
          <i className={main.stamp && main.status!=='offline'?'online':''}/><bdi>{main.name}</bdi>
        </button>
        <small><bdi>{[main.model,main.ip].filter(Boolean).join(' · ')}</bdi></small>
      </div>}
      {main && <div className="nm-hardware" dir="ltr" style={{'--ports':Math.min(ports.length||1,12)}}>
        <div className="nm-front">
          {ports.map((p,i)=>{
            const linked=nodes.find(n=>n.idx===i)?.device.name;
            const label=[p.port,linked,p.up?rate(p.speed_bps):l('אין קישור','Link down')].filter(Boolean).join(' · ');
            return <button key={p.port} className="nm-jack" aria-label={label}
              data-active={!!p.up} aria-pressed={p===port} data-highlight={i===highlight}
              data-fault={!!(p.errors>0||(!p.up && p.required)||[4,6].includes(p.poe_state))}
              onMouseEnter={()=>over(i)} onMouseLeave={()=>over(-1)} onFocus={()=>over(i)} onBlur={()=>over(-1)}
              onClick={()=>{over(-1);pick(p===port && !client?{}:{port:p.port});}}>
              <span><i/><b/></span><em>{i+1}</em>
            </button>;
          })}
          {!ports.length && <small>{l('אין דיווח פורטים','No port data')}</small>}
        </div>
      </div>}
      {nodes.length>0 && main && simple && <svg viewBox="0 0 600 88" preserveAspectRatio="none" className="nm-wires" aria-hidden="true">
        {nodes.map(({idx,device,route},i)=>{
          if(idx<0) return null;
          const x=300+396*((idx+.5)/ports.length-.5);
          const y=600*(i+.5)/nodes.length;
          const line='M'+x+' 0 V14 C'+x+' 57 '+y+' 18 '+y+' 78 V88';
          return <g key={device.id} data-focus={idx===highlight}>
            <path d={line} strokeDasharray={route.via==='FDB'?'4 4':undefined}/>
            <circle r="3"><animateMotion dur="4s" path={line} repeatCount="indefinite"/></circle>
          </g>;
        })}
      </svg>}
      {nodes.length>0 && <div className="nm-nodes" dir="ltr">
        {nodes.map(({device,idx,clients,route})=><div key={device.id} className="nm-branch">
          {idx>=0 && <button className="nm-portlabel" aria-label={route.via+' · '+ports[idx].port}
            onClick={()=>pick({port:ports[idx].port})}>{ports[idx].port} · {rate(ports[idx].speed_bps)}
            {ports[idx].watts!=null && <bdi> · {display(ports[idx].watts)} W</bdi>}</button>}
          <RadioNode {...{ap:device,clients,pick,current,l,choose,explore}}/>
        </div>)}
      </div>}
      <div className="nm-legend">
        {nodes.length>0 && <><span dir="ltr"><i className="two"/>2.4 GHz</span><span dir="ltr"><i className="five"/>5 GHz</span>
          {aps.some(a=>a.radios.some(r=>r.band===6)) && <span dir="ltr"><i className="six"/>6 GHz</span>}
          <span><i className="weak"/>{l('אות חלש','Weak signal')}</span></>}
        {nodes.some(n=>n.route?.via==='FDB' && n.idx>=0) && <span><b/>{l('נתיב דרך המתג','Forwarding path')}</span>}
      </div>
    </div>
    <Inspector {...{main,ap,port,client,connections:selected,select:pick,show:choose,l,onDevice,clear:back,interval,hover,over,from:current.from,navigate,explore,switches}}/>
  </div>;
}
