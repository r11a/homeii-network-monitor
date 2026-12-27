import { useEffect, useState } from 'react';
import { ChevronDown, Copy, Zap } from 'lucide-react';
import { api } from './api';
import { copyText } from './NetworkTools';
import { display, keyOf, poeLabel } from './NetworkMap';

const messages={
  denied:['המפתח עדיין לא התקבל במתג. בדקו שהמפתח הציבורי נוסף באתר הנכון.', 'Key not accepted yet. Check the public key on the correct Alta site.'],
  host_changed:['טביעת המתג השתנתה. החיבור נחסם.', 'The switch fingerprint changed. Connection blocked.'],
  partial:['קריאה חלקית. הסכום דורש מדידה מכל פורטי ה־PoE.', 'Partial reading. All PoE ports are needed for a total.'],
  format:['לא זוהו נתוני הספק עם יחידות תקינות.', 'No power measurements with recognized units.'],
  identity_changed:['זהות המתג או הכתובת השתנתה. רעננו את המפה.', 'Switch identity or address changed. Refresh the map.'],
  busy:['מתבצעת בדיקה אחרת. נסו שוב בעוד רגע.', 'Another check is in progress. Try again shortly.'],
  unreachable:['לא ניתן להתחבר למתג ב־SSH.', 'Could not connect to the switch over SSH.']
};

function Pairing({device:d,l,refresh}) {
  const [config,setConfig]=useState({});
  const [busy,setBusy]=useState(true);
  const [copy,setCopy]=useState('');
  const [open,toggle]=useState(false);
  const path='/engine/hosts/'+d.id+'/alta-poe';
  useEffect(()=>{
    let cancelled=false;
    api(path,{method:'POST',body:JSON.stringify({action:'status',expected_ip:d.ip})})
      .then(info=>{if(!cancelled) setConfig(info);})
      .catch(e=>{if(!cancelled) setConfig({error:e.message});})
      .finally(()=>{if(!cancelled) setBusy(false);});
    return ()=>{cancelled=true;};
  },[path,d.ip]);
  async function run(action) {
    setBusy(true);
    try {
      const body={action,expected_ip:d.ip,fingerprint:config.fingerprint};
      const result=await api(path,{method:'POST',body:JSON.stringify(body)});
      setConfig(result.error?{...config,...result}:result);
      if(!result.error && action!=='prepare') {
        toggle(false);
        refresh?.();
      }
    } catch(e) { setConfig({...config,error:e.message}); }
    finally { setBusy(false); }
  }
  const enabled=config.state==='enabled';
  const error=config.error || (enabled && d.poe_status!=='ok' && d.poe_status);
  return <section className="hnm-pair">
    <div className="z-between">
      <strong>{l('ניטור מקומי','Local monitoring')} · SSH</strong>
      {enabled && <button onClick={()=>toggle(!open)} aria-expanded={open}>{l('הגדרות','Settings')} <ChevronDown size={15}/></button>}
    </div>
    {error && <div role="alert" className="hnm-weak">{l(...(messages[error]||messages.unreachable))}</div>}
    {config.fields?.length>0 && <code dir="ltr">{config.fields.join(' · ')}</code>}
    {busy && <small role="status">{l('בודק…','Checking…')}</small>}
    {enabled && !open && <small role="status">{l('איסוף פעיל בכל דקה','Collecting every minute')}</small>}
    {(!enabled || open) && config.state && <>
      <small>{l('באתר Alta המפתח מעניק הרשאת ניהול מלאה לציוד. HNM מפעיל רק קריאת PoE במתג שנבחר.',
        'The Alta site grants this key full device administration. HNM only reads PoE from this switch.')}</small>
      {config.public_key && <>
        <small dir="ltr">Alta · Settings → System → SSH Keys → Add a new key</small>
        <textarea rows={2} aria-label={l('מפתח ציבורי','Public key')} dir="ltr" readOnly value={config.public_key} onFocus={e=>e.target.select()}/>
        <small>{l('טביעת המתג','Switch fingerprint')} <bdi dir="ltr">{config.fingerprint}</bdi></small>
        <small>{l('השוו את הטביעה למתג לפני ההפעלה. לביטול הרשאת הגישה הסירו את המפתח גם ב־Alta.',
          'Verify the fingerprint before enabling. To revoke access, remove the key in Alta as well.')}</small>
      </>}
    </>}
    {(!enabled || open) && <div className="hnm-power-actions">
      {!config.public_key ? <button disabled={busy} onClick={()=>run('prepare')}>{l('הכנת מפתח SSH','Prepare SSH key')}</button>:<>
        <button disabled={busy} onClick={async()=>setCopy(await copyText(config.public_key)?l('הועתק','Copied'):l('בחרו את הטקסט להעתקה','Select text to copy'))}>
          <Copy size={15}/>{copy||l('העתקת מפתח ציבורי','Copy public key')}
        </button>
        <button disabled={busy} onClick={()=>run('enable')}>{enabled?l('בדיקה עכשיו','Check now'):l('אימות והפעלת ניטור','Verify and enable')}</button>
        {enabled && <button disabled={busy} onClick={()=>run('disable')}>{l('הפסקת ניטור PoE','Pause PoE monitoring')}</button>}
      </>}
    </div>}
  </section>;
}

export default function NetworkPower({device:d,l,byPort,pick,refresh}) {
  const total=d.poe_w;
  const percent=total!=null && d.capacity>0 ? total*100/d.capacity : null;
  const ports=d.poe_count ? Array.from({length:d.poe_count},(_,i)=>d.ports.find(p=>p.poe_slot===i+1)) :
    d.ports.filter(p=>p.watts!=null || p.poe_state || p.poe_enabled!=null);
  const peak=d.poe_model?30:Math.max(1,...ports.map(p=>p?.watts||0));
  return <div className="hnm-power">
    <section className="hnm-box">
      <div className="z-between"><strong><bdi>{d.name}</bdi></strong><small dir="ltr">{d.poe_model||d.model} · {d.ip}</small></div>
      <div className="hnm-power-main"><Zap size={25}/>
        <div><small>{l('סך ההספק לפורטים','Total PoE output')}</small>
          <h2 dir="ltr">{total==null?'—':display(total)} W</h2></div>
        {d.capacity>0 && <div><small>{l('תקציב','Budget')}</small><strong dir="ltr">{d.capacity} W</strong></div>}
        {percent!=null && <div><small>{l('יתרה','Remaining')}</small><strong dir="ltr">{display(Math.max(0,d.capacity-total))} W</strong></div>}
      </div>
      {percent!=null && <div className="hnm-power-load" data-high={d.limits?.poe!=null && percent>d.limits.poe}>
        <div><i style={{width:Math.min(100,percent)+'%'}}/></div><bdi>{display(percent)}%</bdi>
      </div>}
      <small>{l('הספק ה־PoE אינו כולל את צריכת המתג עצמו.','PoE output excludes the switch’s own consumption.')}</small>
      {d.poe_model && refresh && <Pairing {...{device:d,l,refresh}}/>}
    </section>
    <section className="hnm-box">
      <div className="z-between"><strong>{l('הספק לפי פורט','Power by port')}</strong>
        <small>{d.poe_stamp?new Date(d.poe_stamp*1000).toLocaleTimeString('en-GB'):total==null?l('אין מדידת הספק כולל','No total wattage'):''}</small></div>
      {ports.map((p,i)=>{
        const name=p?.port||'Port '+(i+1);
        const peer=byPort.get(keyOf(d.id,name))?.find(c=>c.equipment)?.equipment.name;
        return <button key={i} className="hnm-power-port" disabled={!p} onClick={()=>pick({port:name},d.id)}>
          <span><bdi>{name}</bdi>{peer && <small><bdi>{peer}</bdi></small>}
            {p?.ssh_poe_enabled!=null && <small>{p.ssh_poe_enabled?l('הזנה מופעלת','PoE enabled'):l('הזנה מושבתת','PoE disabled')} · SSH</small>}</span>
          <span className="hnm-power-load" aria-hidden="true"><span><i style={{width:Math.min(100,(p?.watts||0)*100/peak)+'%'}}/></span></span>
          <bdi>{p?.watts!=null?display(p.watts)+' W':poeLabel(p?.poe_state,l)||(p?.poe_enabled===false?l('מושבת','Disabled'):'—')}</bdi>
        </button>;
      })}
      {d.poe_count>0 && <small>{l('פורטים','Ports')} <bdi dir="ltr">1–{d.poe_count}</bdi> · PoE+ · {l('עד 30 ואט לפורט','Up to 30 W per port')}</small>}
      {!ports.length && <small>{l('אין דיווח נפרד לפורטים','No per-port measurements')}</small>}
    </section>
  </div>;
}
