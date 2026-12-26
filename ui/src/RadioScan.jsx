import { useEffect, useState } from 'react';
import { Radar, Clock3, Check, ChevronDown } from 'lucide-react';
import { api } from './api';
import Trace from './NetworkTrace';

const dateText = stamp=>new Date(stamp*1000).toLocaleString('en-GB',{
  day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});

function RadioTrend({r,compare,history,days,l}) {
  const [time,setTime]=useState(null);
  if(!history || history.error) return null;
  const samples=history.samples.filter(s=>s.stamp>=history.now-days*86400);
  const read=center=>s=>{
    const band=s.bands[r.band];
    return band?.width===r.width?band?.scores[center]:undefined;
  };
  const base=read(r.center),other=read(compare?.center);
  if(!samples.some(s=>base(s)!=null||other(s)!=null)) return <small>{l('אין מדידות בטווח הנבחר','No scans in this range')}</small>;
  const first=samples[0].stamp,last=samples.at(-1).stamp;
  const index=time==null?samples.length-1:samples.reduce((best,s,i)=>
    Math.abs(s.stamp-time)<Math.abs(samples[best].stamp-time)?i:best,0);
  const current=samples[index];
  const ceiling=Math.max(1,...samples.flatMap(s=>[base(s)??0,other(s)??0]))*1.1;
  const gap=history.gap;
  const focus=last>first?(current.stamp-first)/(last-first):null;
  const label=l('סריקות בתדר','RF history')+' '+r.band+' GHz';
  return <div className="rf-trend" role="group" aria-label={label}>
    <div className="nh-row"><small>{l('מדד חפיפה · נמוך עדיף','Overlap · lower is better')}</small>
      <small dir="ltr">{dateText(current.stamp)}</small></div>
    <div className="rf-plot" dir="ltr">
      <Trace {...{samples,ceiling,gap,focus}} read={base}/>
      {compare && <Trace {...{samples,ceiling,gap}} read={other} overlay/>}
      {first!==last && <input aria-label={label} aria-valuetext={dateText(current.stamp)} className="nh-position"
        type="range" min={first} max={last} step="1" value={current.stamp}
        onChange={e=>setTime(+e.target.value)} onKeyDown={e=>{
          if(['ArrowLeft','ArrowRight','ArrowDown','ArrowUp'].includes(e.key)){
            e.preventDefault();
            setTime(samples[index+(['ArrowLeft','ArrowDown'].includes(e.key)?-1:1)]?.stamp??current.stamp);
          }
        }}/>}
    </div>
    <div className="rf-legend" aria-live="polite">
      <span>{l('ערוץ','Channel')} {r.channel} <bdi>{base(current)??'—'}</bdi></span>
      {compare && <span>{l('ערוץ','Channel')} {compare.channel} <bdi>{other(current)??'—'}</bdi></span>}
    </div>
    {first!==last?<div className="nh-row" dir="ltr"><small>{dateText(first)}</small><small>{dateText(last)}</small></div>:
      <small>{l('סריקה ראשונה · המגמה תופיע בהמשך','First scan · another will start the trend')}</small>}
  </div>;
}

function ChannelPlan({r,l,history,days}) {
  const [choice,choose]=useState();
  const channels=r.channels;
  const selected=channels.find(c=>c.channel===choice)||channels.find(c=>c.current)||channels[0];
  const compare=selected?.current?channels.find(c=>c.channel===r.compare)||channels.find(c=>!c.current):selected;
  const max=Math.max(1,...channels.map(c=>c.penalty));
  const summary={
    keep:l('להישאר בערוץ','Keep channel')+' '+r.channel,
    consider:l('כדאי לבדוק את ערוץ','Consider channel')+' '+r.suggested,
    collecting:r.votes>=r.required?l('ממתין להשלמת יממה','Waiting for a full day'):
      l('איסוף מדידות','Collecting scans')+' · '+r.votes+' '+l('מתוך','of')+' '+r.required,
    insufficient:l('אין מספיק נתונים להמלצה','Not enough evidence to compare'),
    stale:l('נדרשת סריקה חדשה','Scan again')
  };
  return <article>
    <div className="nh-row"><strong dir="ltr">{r.band} GHz</strong>
      <small>{l('ערוץ','Channel')} {r.channel} {r.width && <> · <bdi dir="ltr">{r.width} MHz</bdi></>}
        {r.noise!=null && <> · {l('רעש','Noise')} <bdi dir="ltr">{r.noise} dBm</bdi></>}</small></div>
    <div className="rf-decision" data-warn={r.decision==='consider'||r.overlap}>
      {r.decision==='keep' && !r.overlap && <Check size={16}/>}{summary[r.decision]}
    </div>
    {r.decision==='consider' && <small>{l('יתרון של לפחות ','At least ')}<bdi dir="ltr">{r.percent}%</bdi>
      {l(' במדד החפיפה במשך יממה לפחות',' less overlap for at least 24 hours')}</small>}
    {r.overlap && <small>{l('חפיפה עם נקודת גישה נוספת באתר','Overlaps another AP on site')}
      {r.decision==='keep' && l(' · אין יתרון ברור למעבר',' · No clear benefit from switching')}</small>}
    <RadioTrend key={days} {...{r,compare,history,days,l}}/>
    {channels.length>0 && !r.stale && <>
      <div className="rf-columns" dir="ltr">
        {channels.map(c=><button key={c.channel} aria-pressed={selected===c} onClick={()=>choose(c.channel)}
          aria-label={l('ערוץ','Channel')+' '+c.channel} data-current={c.current} data-best={r.suggested===c.channel}>
          <i style={{height:Math.max(3,Math.round(38*c.penalty/max))}}/><b>{c.channel}</b>
        </button>)}
      </div>
      <small aria-live="polite">{l('ערוץ','Channel')} {selected.channel} · {selected.count===1?l('שידור חופף אחד','1 overlapping signal'):
        selected.count+' '+l('שידורים חופפים','overlapping signals')}
        {selected.strongest!=null && <> · <bdi dir="ltr">{selected.strongest} dBm</bdi></>}</small>
    </>}
    <small>{r.method==='passive'?l('סריקה פסיבית','Passive scan'):l('נתונים שמורים בלבד','Cached readings only')} · {r.seen} {l('שידורים','signals')}</small>
  </article>;
}

export default function RadioScan({ap,data,l,refresh}) {
  const rf=ap.rf;
  const [key,pair]=useState(rf.switch||rf.sources[0]||'');
  const [pin,setPin]=useState('');
  const [busy,begin]=useState('');
  const [failure,fail]=useState('');
  const [days,range]=useState(7);
  const [history,saveHistory]=useState(null);
  useEffect(()=>{
    if(!rf.stamp) return;
    let live=true;
    api('/engine/hosts/'+ap.id+'/alta-rf/history')
      .then(result=>{if(live) saveHistory(result);})
      .catch(()=>{if(live) saveHistory({error:true});});
    return ()=>{live=false;};
  },[ap.id,rf.stamp,rf.attempt]);
  const errors={
    busy:l('סריקה אחרת מתבצעת כרגע. נסו שוב בעוד דקה.','Another scan is running. Try again in a minute.'),
    denied:l('נקודת הגישה דחתה את המפתח.','The access point rejected the key.'),
    key:l('דרוש מפתח SSH פעיל של מתג Alta באתר.','An enabled Alta switch SSH key is required.'),
    host_changed:l('טביעת השרת השתנתה. הקריאה נעצרה.','Server identity changed. Reading stopped.'),
    identity_changed:l('זהות ההתקן השתנתה. רעננו ובדקו את ההתקן.','Device identity changed. Refresh and verify the device.'),
    format:l('נתוני הסריקה לא זוהו.','Scan format unavailable.')
  };
  async function run(action){
    begin(action);fail('');
    try {
      const result=await api('/engine/hosts/'+ap.id+'/alta-rf',{method:'POST',
        body:JSON.stringify({action,expected_ip:ap.ip,switch:key,fingerprint:pin})});
      if(result.error) fail(result.error);
      if(result.fingerprint) setPin(result.fingerprint);
      else refresh?.();
    } catch(e){fail(e.message);}
    finally{begin('');}
  }
  const error=failure||rf.error||(!rf.sources.length?'key':null);
  return <section className="rf-scan" aria-label={l('סריקת RF','RF scan')}>
    <div className="nh-row">
      <div><h2>{l('סביבת הרדיו','Radio environment')}</h2>
        {rf.stamp && <small>{l('סריקה אחרונה','Last scan')} <bdi dir="ltr">{new Date(rf.stamp*1000).toLocaleString('en-GB',
          {day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})}</bdi></small>}</div>
      <div className="nh-actions">
        {!rf.paired && rf.sources.length>1 && <select aria-label={l('מפתח אתר','Site key')} value={key}
          onChange={e=>{pair(e.target.value);setPin('');}} disabled={!!busy}>
          {rf.sources.map(id=><option key={id} value={id}>{data.equipment.find(d=>d.id===id)?.name}</option>)}</select>}
        {rf.paired && <button disabled={!!busy} aria-pressed={rf.auto} onClick={()=>run(rf.auto?'pause':'schedule')}>
          <Clock3 size={15}/>{rf.auto?l('כל 6 שעות · פעיל','Every 6h · on'):l('כל 6 שעות','Every 6h')}</button>}
        {key && <button disabled={!!busy} onClick={()=>run(rf.paired||pin?'scan':'prepare')}>
          <Radar size={17}/>{busy?busy==='scan'?l('סורק…','Scanning…'):l('בודק…','Checking…'):
            rf.paired?l('סריקת RF','Scan RF'):pin?l('אימות וסריקה','Verify and scan'):l('חיבור לסריקת RF','Connect RF scan')}</button>}
      </div>
    </div>
    {pin && !rf.paired && <div className="rf-auth">
      <small>{l('אמתו את טביעת שרת ה־SSH לפני שימוש במפתח האתר לקריאה.','Verify this AP fingerprint before using the site key.')}</small>
      <bdi dir="ltr">{ap.ip} · {pin}</bdi>
    </div>}
    {error && <small role="alert">{errors[error]||l('לא ניתן להשלים את הקריאה ב־SSH.','SSH reading unavailable.')}</small>}
    {rf.stamp && <div className="nh-row rf-period">
      <small>{l('היסטוריית סריקות','Scan history')}</small>
      <div className="nh-picker" role="group" aria-label={l('טווח סריקות','Scan range')} dir="ltr">
        {[1,7,30].map(n=><button key={n} aria-pressed={n===days} onClick={()=>range(n)}>{n===1?'24h':n+'d'}</button>)}
      </div>
    </div>}
    {history?.error && <small role="alert">{l('טעינת ההיסטוריה נכשלה','Could not load scan history')}</small>}
    {rf.radios?.length>0 && <div className="rf-grid">{[...rf.radios].sort((a,b)=>a.band-b.band).map(r=>
      <ChannelPlan key={r.band+'-'+r.channel+'-'+rf.stamp} {...{r,l,history,days}}/>)}</div>}
    {rf.stamp && <details><summary><ChevronDown size={14}/>{rf.radios?.length?
      l('איך נקבעת ההמלצה','How recommendations work'):l('SSH מחובר · אין נתוני סריקה זמינים','SSH connected · RF readings unavailable')}</summary>
      <small>{l('עמודה נמוכה מציינת פחות חפיפה משוערת לפי רוחב הערוץ ועוצמת השידורים שנקלטו. סריקה אחת אינה מוכיחה שיש הפרעה. HNM אינו משנה ערוצים.',
        'Lower bars mean less estimated overlap by channel width and signal strength. A scan cannot establish interference on its own. HNM never changes channels.')}</small>
      {history?.required && <small>{l(
        'התראה דורשת לפחות '+history.required+' סריקות נפרדות לאורך יממה. בכל סריקה נדרש יתרון של '+history.min_percent+'% לפחות וגם '+history.min_gain+' נקודות לפחות לאותו ערוץ. סריקות צפופות לא מקצרות את ההמתנה.',
        'An alert needs at least '+history.required+' scans over 24 hours. The same channel must improve the score by at least '+history.min_percent+'% and '+history.min_gain+' points every time. Rapid scans do not shorten the wait.')}</small>}
      <small>{l('בחרו עמודה להשוואה בגרף. הקו התחתון מסמן את הערוץ הנוכחי. פער בגרף מציין מידע חסר. ערוצי DFS אינם נכללים בהמלצות.',
        'Choose a bar to compare it on the chart. The current channel is underlined. Gaps indicate missing data. DFS channels are excluded.')}</small>
    </details>}
  </section>;
}
