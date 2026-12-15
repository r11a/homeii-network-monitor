import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, RotateCcw, Trash2 } from 'lucide-react';
import { api } from './api';
import { Hardware, IconChoice } from './EquipmentArt';
import { Pager, Switcher } from './NetworkViews';

const tones = ['', 'rose', 'gold', 'iris', 'clay', 'slate'];

export function orderedGroups(groups, options) {
  const indexed = new Map(groups.map(g => [g.name, g]));
  const result = options.map(style => {
    const group = indexed.get(style.name);
    indexed.delete(style.name);
    return {total:0,...group,...style};
  });
  return result.concat([...indexed.values()]);
}

function CategoryManager({ groups, categories, l, act, post, busy }) {
  const [draft, edit] = useState(null);
  const [name, choose] = useState(null);
  const [adding, create] = useState(false);
  const [input, type] = useState('');
  const rows = draft || groups.map(({name,label='',icon='',tone=''})=>({name,label,icon,tone}));
  const index = Math.max(0,rows.findIndex(row=>row.name===name));
  const row = rows[index];
  const patch = value => edit(rows.map((item,i)=>i===index?{...item,...value}:item));
  function move(offset) {
    const next = [...rows];
    next.splice(index,1);
    next.splice(index+offset,0,row);
    choose(row.name);
    edit(next);
  }
  return <div className="z-stack">
    <div className="z-between">
      <h2>{l('סדר ומראה הקטגוריות','Category order and appearance')}</h2>
      <button disabled={busy} onClick={()=>create(!adding)}>{adding?l('סגירה','Close'):l('קטגוריה חדשה','New category')}</button>
    </div>
    {adding && <div className="z-pair">
      <input aria-label={l('שם הקטגוריה','Category name')} placeholder={l('שם הקטגוריה','Category name')} maxLength={128}
        value={input} onChange={e=>type(e.target.value)} />
      <button disabled={busy || !input.trim() || rows.some(r=>r.name===input.trim())} onClick={()=>{
        edit([...rows,{name:input.trim(),label:'',tone:'',icon:''}]);choose(input.trim());type('');create(false);
      }}>{l('הוספה לרשימה','Add to list')}</button>
    </div>}
    {row && <>
      <div className="z-line-tools">
        <select aria-label={l('בחירת קטגוריה','Choose category')} value={row.name} onChange={e=>choose(e.target.value)}>
          {rows.map((v,i)=><option key={v.name} value={v.name}>{i+1} · {v.name||l('ללא קטגוריה','Ungrouped')}</option>)}
        </select>
        <button aria-label={l('הזזה למעלה','Move up')} disabled={!index || busy} onClick={()=>move(-1)}><ArrowUp size={16}/></button>
        <button aria-label={l('הזזה למטה','Move down')} disabled={index===rows.length-1 || busy} onClick={()=>move(1)}><ArrowDown size={16}/></button>
      </div>
      <div className="z-pair">
        <div className="z-style-preview" data-tone={row.tone}>
          <Hardware name={row.name} override={row.icon} size={94}/>
          <strong>{row.label || row.name || l('ללא קטגוריה','Ungrouped')}</strong>
        </div>
        <div className="z-stack">
          <label>{l('שם לתצוגה','Display label')}
            <input value={row.label} placeholder={row.name} maxLength={80} onChange={e=>patch({label:e.target.value})}/>
          </label>
          <IconChoice {...{l,disabled:busy}} value={row.icon} onChange={icon=>patch({icon})}/>
          <div role="group" aria-label={l('גוון','Accent')} className="z-accents">
            {tones.map((tone,i)=><button key={tone} data-tone={tone} aria-pressed={tone===row.tone}
              aria-label={l(['רגיל','ורד','זהב','איריס','חרס','אפור'][i],tone||'Default')} onClick={()=>patch({tone})}/>)}
          </div>
        </div>
      </div>
      <small>{l('שם התצוגה והצבע משותפים לאתר. הרשאות וקבוצות Zabbix נשארות כפי שהן.','Labels and colors apply site-wide. Zabbix permissions and groups stay intact.')}</small>
    </>}
    <div className="z-between">
      <button className="z-primary" disabled={!draft || busy} onClick={async()=>{
        if(await act(()=>post('/engine/categories',{previous:categories,items:rows.map(item=>({...item,label:item.label.trim()}))}),l('הקטגוריות נשמרו','Categories saved'))) edit(null);
      }}>{l('שמירת קטגוריות','Save categories')}</button>
      {row && <button disabled={busy} onClick={()=>{
        if(groups.find(g=>g.name===row.name)?.total)patch({tone:'',icon:'',label:''});
        else { edit(rows.filter(r=>r!==row)); choose(null); }
      }}>{groups.find(g=>g.name===row.name)?.total?l('איפוס עיצוב','Reset style'):l('הסרת קטגוריה ריקה','Remove empty category')}</button>}
    </div>
  </div>;
}

function RecycleBin({ l, post, busy, act, time }) {
  const [rows, setRows] = useState(null);
  const [page, go] = useState(1);
  const [selected, select] = useState('');
  const [confirm, setConfirm] = useState('');
  const [search, find] = useState('');
  useEffect(()=>{
    let active = true;
    api('/engine/recycle-bin').then(data=>{if(active)setRows(data.rows);}).catch(()=>{if(active)setRows(false);});
    return ()=>{active=false;};
  },[]);
  if(!rows)return <small>{rows===false?l('טעינת הסל נכשלה','Bin unavailable'):l('טוען…','Loading…')}</small>;
  const list=rows.filter(d=>(d.name+' '+d.ip).toLowerCase().includes(search.toLowerCase()));
  const current=Math.min(page,Math.max(1, Math.ceil(list.length/4)));
  async function apply(d, action){
    if(await act(()=>post('/engine/recycle-bin/'+d.id,{action,confirm:d.ip}),action==='restore'?l('ההתקן שוחזר','Device restored'):l('ההתקן נמחק','Device deleted'))){
      select('');setConfirm('');setRows(rows.filter(r=>r.id!==d.id));
    }
  }
  return <div className="z-stack">
    <small>{l('הניטור בסל מושהה. המדידות נשמרות לפי מדיניות השמירה של Zabbix.','Monitoring is paused in the bin. Zabbix retention applies to measurements.')}</small>
    {rows.length>0 && <input type="search" placeholder={l('שם או כתובת','Name or IP')} value={search} onChange={e=>{find(e.target.value);go(1);}}/>}
    {!list.length && <p>{l('אין התקנים להצגה','No devices to display')}</p>}
    {list.slice((current-1)*4,current*4).map(d=><div key={d.id} className="z-stack">
      <div className="z-between">
        <div className="z-copy"><strong>{d.name}</strong><small><bdi>{d.ip}</bdi> · {time(d.stamp)} {d.paused && l('· יחזור מושהה','· Restores paused')}</small></div>
        <div className="z-line-tools">
          <button disabled={busy} onClick={()=>apply(d,'restore')}><RotateCcw size={15}/>{l('שחזור','Restore')}</button>
          <button disabled={busy} aria-label={l('מחיקה לצמיתות','Permanently delete')+' '+d.name} onClick={()=>{select(selected===d.id?'':d.id);setConfirm('');}}><Trash2 size={15}/></button>
        </div>
      </div>
      {selected===d.id && <div className="z-line-tools">
        <input placeholder={l('למחיקה כולל ההיסטוריה הקלידו IP','Type IP to erase device and history')} value={confirm} onChange={e=>setConfirm(e.target.value)}/>
        <button disabled={busy || confirm!==d.ip} onClick={()=>apply(d,'purge')}>{l('מחיקה לצמיתות','Permanently delete')}</button>
      </div>}
    </div>)}
    <Pager l={l} page={current} size={4} total={list.length} onChange={go}/>
  </div>;
}

export default function InventoryTools(props) {
  const [mode,setMode]=useState('categories');
  const {l}=props;
  return <section className="z-section z-stack">
    <Switcher label={l('ניהול מלאי','Inventory management')} value={mode} onChange={setMode}
      items={[[ 'categories',l('קטגוריות','Categories')],['bin',l('סל מחזור','Recycle bin')]]}/>
    {mode==='categories'?<CategoryManager {...props}/>:<RecycleBin {...props}/>}
  </section>;
}
