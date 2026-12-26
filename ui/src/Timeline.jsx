import { useEffect, useState } from 'react';
import { api } from './api';
import { Switcher } from './NetworkViews';

const actions = {
  added:['הצטרף לניטור','Monitoring started'], trash:['הועבר לסל','Moved to bin'], restore:['שוחזר','Restored'],
  purge:['נמחק','Deleted'], edit:['עריכת התקן','Device edited'], pause:['ניטור הושהה','Paused'], resume:['ניטור חודש','Resumed'],
  move:['שינוי IP מאומת','Verified IP change'],address:['שינוי כתובת ידני','Manual address change'],
  open:['תקלה','Opened'],escalate:['הסלמה','Escalation'],recovered:['סגירה','Closed'],note:['הערה','Note'],
  accepted:['קבלת טיפול','Accepted'],assign:['הקצאה','Assigned'], owner:['אחריות','Owner'],
};
const fields = {name:'שם',icon:'אייקון',model:'דגם',manufacturer:'יצרן',category:'קטגוריה',group:'קטגוריה',
  location:'מיקום',notes:'הערות',parent:'חיבור',critical:'חשיבות',pinned:'נעיצה'};

export default function Timeline({ l, time, host='', reload, addresses=false }) {
  const [page,go] = useState(1);
  const [mode,pick] = useState(addresses?'addresses':'all');
  const [data,show]=useState(null);
  useEffect(()=>{
    let live=true;
    show(null);
    const params = new URLSearchParams({host,page,addresses:mode==='addresses'});
    api('/engine/timeline?'+params).then(response=>{if(live)show(response);}).catch(()=>{if(live)show(false);});
    return ()=>{live=false;};
  },[host,page,mode,reload]);
  return <section className="z-section z-stack">
    <div className="z-between">
      <Switcher label={l('סינון ציר הזמן','Filter timeline')} value={mode} onChange={v=>{pick(v);go(1);}}
        items={[[ 'all',l('תקלות ושינויים','Events and changes')],['addresses',l('היסטוריית כתובות','Address history')]]}/>
      {(page>1 || data?.more) && <div className="z-line-tools">
        <button disabled={page===1} onClick={()=>go(page-1)}>{l('הקודם','Previous')}</button>
        <small>{page}</small>
        <button disabled={!data?.more} onClick={()=>go(page+1)}>{l('הבא','Next')}</button>
      </div>}
    </div>
    {!data && <small>{data===false?l('הטעינה נכשלה','Unavailable'):l('טוען…','Loading…')}</small>}
    {data && !data.entries?.length && <small>{l('אין עדיין אירועים בתצוגה הזו','No events in this view yet')}</small>}
    {data?.entries?.map(e=><div className="z-history-line" key={e.seq}>
      <small><bdi>{time(e.stamp)}</bdi></small>
      <strong>{e.action==='recovered' && e.actor==='HNM' && e.code==='ip_changed'?l('כתובת הניטור עודכנה אוטומטית','Monitoring address updated automatically'):
        e.action==='open' && e.code==='ip_changed'?l('זוהתה כתובת חדשה','New address detected'):
        e.action==='open' && e.code==='identity_changed'?l('חשד להחלפת התקן','Possible device replacement'):
        actions[e.action]?l(...actions[e.action]):e.action}</strong>
      <span dir="auto">{e.action==='edit'?l(e.detail.split(', ').map(k=>fields[k]||k).join(', '),e.detail):e.detail}</span>
      <small>{e.actor}</small>
    </div>)}
  </section>;
}
