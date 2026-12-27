import { useState } from 'react';
import { api } from './api';

export default function SwitchControl({main,port,l}) {
  const [preview,setPreview]=useState(null);
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState('');
  const labels={
    poe_test:l('בדיקת PoE בפורט פנוי','Test idle PoE port'),
    poe_cycle:l('אתחול PoE','Restart PoE'),poe_off:l('כיבוי PoE','Disable PoE'),poe_on:l('הפעלת PoE','Enable PoE'),
    port_off:l('השבתת פורט','Disable port'),port_on:l('הפעלת פורט','Enable port')
  };
  async function send(action,ticket) {
    setBusy(true);
    setMessage('');
    try {
      const result=await api('/engine/hosts/'+encodeURIComponent(main.id)+'/switch-control',{
        method:'POST',headers:{'X-HNM-Control':'1'},
        body:JSON.stringify({action,port:port.port,expected_ip:main.ip,ticket})
      });
      if (!ticket && result.ticket) setPreview({...result,action});
      else if (ticket && result.verified) {
        setPreview(null);
        setMessage(result.off_observed && result.enabled?l('הכיבוי אומת · ההזנה חזרה אחרי '+result.seconds+' שניות','Off verified · Power restored after '+result.seconds+' s'):
          result.recovery==='online'?l('ההזנה חזרה וההתקן מגיב','Power restored · Device online'):
          result.recovery==='unknown'?l('ההזנה הופעלה מחדש. חזרת ההתקן לא אומתה','PoE enabled again · Device recovery unverified'):
          labels[action]+' · '+l('אומת במתג','Verified on switch'));
      } else throw new Error();
    } catch (e) {
      setPreview(null);
      setMessage(({
        control_expired:l('האישור פג או שהחיבורים השתנו. יש לבדוק שוב','Confirmation expired or connections changed. Review again.'),
        control_state:l('מצב הפורט הנוכחי אינו מתאים לפעולה','Current port state does not allow this action'),
        control_protected:l('הפורט מוגן או שאינו זמין לשליטה','Port protected or unavailable'),
        control_busy:l('פעולה אחרת מתבצעת כעת','Another operation is in progress')
      })[e.message] || (ticket?l('התוצאה לא אומתה. בדוק במתג לפני פעולה נוספת','Result unverified. Check the switch before retrying.'):
        l('לא ניתן לאמת את המתג','Could not verify the switch')));
    } finally { setBusy(false); }
  }
  return <section className="nm-control" aria-busy={busy}>
    {!preview ? <div>{port.control.map(a=><button type="button" key={a} disabled={busy}
      onClick={()=>send(a)}>{labels[a]}</button>)}</div> : <>
      <strong>{labels[preview.action]} · <bdi>{main.name} / {port.port}</bdi></strong>
      <small>{preview.enabled?l('פעיל כעת','Currently enabled'):l('כבוי כעת','Currently disabled')}
        {['poe_cycle','poe_test'].includes(preview.action) && l(' · החשמל ינותק ל־5 שניות',' · Power off for 5 seconds')}</small>
      {preview.action==='poe_test' && <small>{l('לא זוהו קישור, תעבורה או צריכה. יש לאשר רק אם השקע פנוי.','No link, traffic or power draw detected. Confirm only if the socket is empty.')}</small>}
      <small>{l('חיבורים שנצפו ועשויים להיות מושפעים','Observed connections that may be affected')} ({preview.impact.length})</small>
      <ul>{preview.impact.map(d=><li key={d.mac}><bdi>{d.name || d.mac}</bdi> <small>{d.ip || (d.name && d.mac)}</small></li>)}</ul>
      <small>{l('ייתכנו התקנים נוספים שלא זוהו','Other devices may be affected')}</small>
      <div><button type="button" disabled={busy} onClick={()=>setPreview(null)}>{l('ביטול','Cancel')}</button>
        <button type="button" className="nm-confirm" disabled={busy}
          onClick={()=>send(preview.action,preview.ticket)}>{l('אישור וביצוע','Confirm action')}</button></div>
    </>}
    <output>{busy?(preview?l('מבצע ובודק…','Applying and verifying…'):l('בודק במתג…','Checking switch…')):message}</output>
  </section>;
}
