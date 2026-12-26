import { useState } from 'react';
import { Radar, Clock3, Check, ChevronDown } from 'lucide-react';
import { api } from './api';

function ChannelPlan({r,l}) {
  const [choice,choose]=useState();
  const channels=r.channels;
  const selected=channels.find(c=>c.channel===choice)||channels.find(c=>c.current)||channels[0];
  const max=Math.max(1,...channels.map(c=>c.penalty));
  const summary={
    keep:l('להישאר בערוץ','Keep channel')+' '+r.channel,
    consider:l('כדאי לבדוק את ערוץ','Consider channel')+' '+r.suggested,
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
    {r.overlap && <small>{l('חפיפה עם נקודת גישה נוספת באתר','Overlaps another AP on site')}
      {r.decision==='keep' && l(' · אין יתרון ברור למעבר',' · No clear benefit from switching')}</small>}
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
    {rf.radios?.length>0 && <div className="rf-grid">{rf.radios.map(r=>
      <ChannelPlan key={r.band+'-'+r.channel+'-'+rf.stamp} {...{r,l}}/>)}</div>}
    {rf.stamp && <details><summary><ChevronDown size={14}/>{rf.radios?.length?
      l('איך נקבעת ההמלצה','How recommendations work'):l('SSH מחובר · אין נתוני סריקה זמינים','SSH connected · RF readings unavailable')}</summary>
      <small>{l('עמודה נמוכה מציינת פחות חפיפה משוערת לפי רוחב הערוץ ועוצמת השידורים שנקלטו. סריקה אחת אינה מוכיחה שיש הפרעה. HNM אינו משנה ערוצים.',
        'Lower bars mean less estimated overlap by channel width and signal strength. A scan cannot establish interference on its own. HNM never changes channels.')}</small>
      <small>{l('קו תחתון מציין את הערוץ הנוכחי. ערוצי DFS אינם נכללים בהמלצות.','The current channel is underlined. DFS channels are excluded.')}</small>
    </details>}
  </section>;
}
