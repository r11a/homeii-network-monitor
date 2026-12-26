import { CategoryPicker, DeviceIconPicker, IconPreferences } from './EquipmentArt';
import { orderedGroups } from './InventoryTools';
import Timeline from './Timeline';
import EngineOperations from './EngineOperations';
import GuardCenter, { DeviceServices, NetworkDashboard } from './GuardCenter';
import AddDevices from './AddDevices';
import { BulkEditor, DeviceEditor, IdentityReview, Telemetry } from './DeviceAdmin';
import EngineSettings from './EngineSettings';
import { DeviceMonitor, DeviceIdentity } from './EngineHistory';
import { Categories, Devices, Incidents, Switcher, moveLabel } from './NetworkViews';
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Bell,
  ChartNoAxesCombined,
  Check,
  CircleHelp,
  LayoutGrid,
  LogOut,
  ArrowRightLeft,
  ChevronDown,
  Ellipsis,
  Languages,
  Unplug,
  Upload,
  Maximize,
  Minimize,
  Moon,
  Network,
  Plus,
  RefreshCw,
  Radar,
  Server,
  Settings,
  SlidersHorizontal,
  ListChecks,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import { api } from './api';
import { AuthScreen } from './App';

const labels = {
  online: ['זמין', 'Online'],
  offline: ['מנותק', 'Offline'],
  unknown: ['אין מדידה עדכנית', 'No fresh measurement'],
  paused: ['מושהה', 'Paused'],
  maintenance: ['בתחזוקה', 'Maintenance'],
};
const errors = {
  sound_unavailable: ['הדפדפן חסם הפעלת צליל. אפשר לנסות שוב מתוך התצוגה שלי.','Sound was blocked. Try again in My view.'],
  device_in_bin: ['ההתקן שמור בסל המחזור. פתחו הגדרות ← קטגוריות וסל מחזור כדי לשחזר.','Device in recycle bin. Restore it from Setup → Categories and bin.'],
  invalid_backup: ['קובץ או פורמט גיבוי לא תקין.', 'Invalid or incompatible backup.'],
  backup_changed: ['המלאי או ההגדרות השתנו. טענו שוב את התצוגה המקדימה.', 'Inventory or settings changed. Preview again.'],
  backup_storage: ['לא ניתן לקרוא או לכתוב את הגיבוי. בדקו מקום פנוי והרשאות.', 'Backup storage unavailable. Check free space and permissions.'],
  inactive_device: ['ההתקן בהסגר או טרם אושר.', 'Device is quarantined or not approved.'],
  invalid_video_inventory: [
    'בדקו שהקובץ מכיל MAC ייחודי ופרטי ציוד בכל שורה, עד 500 רשומות.',
    'Expected up to 500 rows with unique MAC addresses and equipment details.',
  ],
  invalid_reference: [
    'נדרש CSV לפי התבנית עם 5 עמודות מלאות ועד 500 כתובות MAC ייחודיות.',
    'Use the CSV template with all five fields filled and up to 500 unique MAC addresses.',
  ],
  video_discovery_busy: [
    'גילוי כבר הופעל. אפשר לנסות שוב כעבור 15 שניות.',
    'Discovery was just started. Retry after 15 seconds.',
  ],
  video_discovery_unavailable: [
    'לא ניתן לשלוח בקשת גילוי. בדקו שלתוסף יש חיבור לרשת המקומית של הציוד.',
    'Unable to send discovery. Check the add-on connection to the equipment LAN.',
  ],
  snmp_privacy_required: [
    'הזינו שם משתמש ולפחות 8 תווים בכל שדה סיסמה. בפרופיל Alta יש סיסמה אחת.',
    'Enter a username and at least 8 characters in each password field. The Alta profile uses one password.',
  ],
  source_conflict: ['מקור אחר כבר מדווח על המדד הזה.', 'This measurement already has an active source.'],
  identity_changed: [
    'פרטי ההתקן או החיבור השתנו. רעננו את הזיהוי ובדקו שוב.',
    'Device or connection details changed. Refresh identification and review again.',
  ],
  invalid_csv: ['בחרו CSV עם עמודת IP או גיבוי JSON של Uptime Kuma, עד 500 התקנים.', 'Use a CSV with an IP column or Uptime Kuma JSON, up to 500 devices.'],
  invalid_oid: ['יש להזין לפחות מזהה OID מספרי תקין אחד.', 'Enter at least one valid numeric OID.'],
  community_required: ['נדרש שם קהילה לקריאה בלבד.', 'A read-only community is required.'],
  network_local_only: ['ניטור ציוד רשת זמין לכתובת פרטית של התקן ברשת המקומית.', 'Network monitoring requires a private LAN address.'],
  network_interface_mismatch: ['ממשק SNMP קיים מצביע ליעד אחר. בדקו את כתובת הממשק ב־Zabbix.', 'The SNMP interface targets a different address. Check the interface in Zabbix.'],
  network_interface_shared: ['הממשק משותף לבדיקות אחרות או מנוהל מחוץ לפרופיל. עדכנו את פרטי הגישה ב־Zabbix.', 'This interface is shared or externally managed. Update its credentials in Zabbix.'],
  metric_exists: ['המדד כבר מוגדר.', 'This metric is already configured.'],
  external_host: [
    'הפעולה זמינה רק להתקן HOMEii עם קטגוריה אחת.',
    'This requires a HOMEii device with a single group.',
  ],
  linked_host: ['יש להעביר את ההתקנים התלויים לחיבור אחר לפני מחיקה.', 'Reassign dependent devices before deletion.'],
  invalid_parent: [
    'הקשר אינו אפשרי. יש לבחור התקן שאינו תלוי בהתקן הנוכחי.',
    'Select an upstream device that does not depend on this device.',
  ],
  engine_unreachable: [
    'אין חיבור למנוע הניטור. בדוק את מצב התוסף ונסה שוב.',
    'Cannot reach the monitoring engine. Check the add-on and retry.',
  ],
  engine_access_denied: [
    'אין הרשאה לפעולה ב־Zabbix. יש לבדוק את הרשאות החיבור.',
    'Zabbix denied access. Check the connection permissions.',
  ],
  duplicate_device_name: ['שם ההתקן כבר בשימוש. בחרו שם אחר.', 'This device name is in use. Choose another name.'],
  device_category_rejected: [
    'Zabbix דחה את הקטגוריה. נסו לבחור קטגוריה קיימת.',
    'Zabbix rejected the category. Try an existing category.',
  ],
  device_tags_rejected: ['Zabbix דחה את תגיות ההתקן.', 'Zabbix rejected the device tags.'],
  host_not_found: ['ההתקן אינו נמצא במלאי הנוכחי.', 'Device not in current inventory.'],
  engine_request_rejected: ['Zabbix דחה את הבקשה.', 'Zabbix rejected the request.'],
  engine_not_configured: ['מנוע הניטור עדיין לא הוגדר.', 'The monitoring engine is not configured yet.'],
  duplicate_address: ['הכתובת כבר משויכת להתקן מנוטר.', 'This address already belongs to a monitored device.'],
  invalid_ip: ['יש להזין כתובת IP תקינה.', 'Enter a valid IP address.'],
  invalid_local_network: [
    'בחר רשת מקומית IPv4 עד 4,096 כתובות, למשל 192.168.1.0/24.',
    'Enter a private IPv4 network of up to 4,096 addresses, such as 192.168.1.0/24.',
  ],
  invalid_server_url: ['כתובת שרת לא תקינה.', 'Enter a valid server URL.'],
  credentials_required: ['יש להזין שם משתמש וסיסמה.', 'Enter a username and password.'],
  check_unavailable: ['אין בדיקת זמינות פעילה להתקן הזה.', 'This device has no active availability check.'],
  icmp_template_missing: ['פרופיל בדיקת הזמינות חסר במנוע.', 'The ICMP monitoring template is missing.'],
  unsupported_engine_version: ['נדרש Zabbix בגרסה 7.', 'Zabbix version 7 is required.'],
  notifications_unavailable: [
    'התראות בדפדפן אינן זמינות או שההרשאה חסומה.',
    'Browser notifications are unavailable or blocked.',
  ],
};

function Modal({ wide, title, children, close, l, locked = false, back, inactive = false }) {
  const dialogRef = useRef(null);
  useEffect(() => {
    if (inactive) return;
    const previous = document.activeElement;
    const dialog = dialogRef.current;
    const first = dialog?.querySelector('[data-initial-focus]') || dialog?.querySelector('input,button');
    first?.focus();
    const keyboard = (event) => {
      if (event.key === 'Escape' && !dialog?.getAttribute('aria-busy')) {
        event.preventDefault();
        close();
      }
      if (event.key === 'Tab') {
        const nodes = [
          ...dialog.querySelectorAll('button:enabled,input:enabled,select:enabled,a[href],summary'),
        ].filter((node) => node.getClientRects().length);
        if (!nodes.length) return;
        if (event.shiftKey && document.activeElement === nodes[0]) {
          event.preventDefault();
          nodes.at(-1).focus();
        } else if (!event.shiftKey && document.activeElement === nodes.at(-1)) {
          event.preventDefault();
          nodes[0].focus();
        }
      }
    };
    document.addEventListener('keydown', keyboard);
    return () => {
      document.removeEventListener('keydown', keyboard);
      previous?.focus();
    };
  }, [close, inactive]);
  return (
    <div className="z-overlay" hidden={inactive}>
      <section
        ref={dialogRef}
        className={wide ? 'z-dialog z-wide' : 'z-dialog'}
        role="dialog"
        aria-busy={locked || undefined}
        aria-modal="true"
        aria-label={title}
      >
        <div className="z-dialog-head">
          {back && (
            <button className="z-go-back" disabled={locked} onClick={back}>
              <ArrowLeft size={17} />{l('חזרה', 'Back')}
            </button>
          )}
          <h2>{title}</h2>
          <button disabled={locked} onClick={close} title={l('סגירה', 'Close')} aria-label={l('סגירה', 'Close')}>
            <X size={20} />
          </button>
        </div>
        {children}
      </section>
    </div>
  );
}

function HeaderMenu({ label, icon: Icon, current, children, showLabel=false, count, tone }) {
  const title = count ? label+' · '+count : label;
  const [open, setOpen] = useState(false);
  const root = useRef(null);
  useEffect(()=>{
    if(!open) return;
    const outside = (e)=>{ if(!root.current?.contains(e.target)) setOpen(false); };
    document.addEventListener('pointerdown',outside);
    return ()=>document.removeEventListener('pointerdown',outside);
  },[open]);
  return <div className={count?'z-header-menu z-alert-menu '+tone:'z-header-menu'} ref={root}
    onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget))setOpen(false);}}
    onKeyDown={e=>{
      if(e.key==='Escape' && open){
        e.preventDefault();
        setOpen(false);
        root.current.firstElementChild.focus();
      }
    }}>
    <button aria-label={title} aria-expanded={open} aria-live={count?'polite':undefined} aria-current={current?'page':undefined}
      title={title} onClick={()=>setOpen(!open)}>
      {showLabel && <span>{label}</span>}<Icon size={showLabel?14:count?17:19}/>
      {count && <b dir="ltr">{count>99?'99+':count}</b>}
    </button>
    {open && <div className="z-header-options" role={count?'region':undefined} aria-label={count?title:undefined}
      onClick={e=>{if(e.target.closest('button'))setOpen(false);}}>
      {count && <strong className="z-alert-title"><bdi>{label}</bdi> · <bdi>{count}</bdi></strong>}
      {children}
    </div>}
  </div>;
}

function MonitorHealth({health, l, time, stale}) {
  const checks = {
    probes: [l('בדיקות רשת עדכניות','Fresh network checks'),l('כולל התקנים שנמדדו ולא ענו','Includes measured offline devices')],
    journal: [l('יומן תקלות','Incident journal'),l('בדקו את חיבור Zabbix ואת רישום התקלות','Check Zabbix and the event journal')],
    collector: [l('איסוף מדדים ובדיקת IP','Metrics and IP checks'),l('בדקו את יומן איסוף המדדים','Check the collector log')],
    ha: [l('קריאת Home Assistant','Home Assistant read'),l('בדקו את החיבור ואת מרווח הרענון','Check pairing and refresh interval')],
    snmp: [l('ציוד SNMP','SNMP devices'),l('בדקו דיווחים אחרונים במסך הרשת','Check last reports in Network')],
    poe: [l('מדידות הספק PoE','PoE readings'),l('בדקו את חיבור המתג','Check switch connectivity')],
    rf: [l('סריקות RF · 5 GHz','RF scans · 5 GHz'),l('בדקו את מועד הסריקה בכל נקודה','Review the last scan on each AP')],
    events: [l('רשימת תקלות','Incident list'),l('רק חלק מהאירועים זמינים','Only some events are available')],
    backup: [l('גיבוי יומי','Daily backup'),l('בדקו את הגיבוי האחרון','Review the latest backup')],
    disk: [l('שטח פנוי','Free space'),l('בדקו את האחסון בשרת','Check server storage')],
  };
  const states = {ok:l('תקין','Current'),starting:l('ממתין לנתונים','Waiting'),late:l('לא עדכני','Overdue'),
    partial:l('חלקי','Partial'),error:l('שגיאה','Error'),low:l('שטח נמוך','Low space')};
  if (stale || !health) return <p>{l('אין נתוני ניטור עדכניים','No current monitoring data')}</p>;
  return <div className="z-health-list">
    {health.rows.map(r=>{
      const ok=r.state==='ok', waiting=r.state==='starting';
      const [title, hint]=checks[r.key] || [r.key,''];
      return <div key={r.key} className={ok?'z-online':waiting?'z-unknown':'z-warn'}>
        <span><strong>{title}</strong>
          {r.key==='probes' && <small>{hint}</small>}
          {r.key!=='probes' && !ok && !waiting && <small>{hint}</small>}
          {!!r.stamp && <small>{l('הצלחה אחרונה','Last success')} · <bdi>{time(r.stamp)}</bdi></small>}
        </span>
        <span className="z-state">
          {r.current!=null && <bdi dir="ltr">{r.current} / {r.total}</bdi>}
          {r.free_mb!=null && <bdi dir="ltr">{(r.free_mb/1024).toFixed(1)} GB</bdi>}
          {(!ok || (r.current==null && r.free_mb==null)) && states[r.state]}
        </span>
      </div>;
    })}
  </div>;
}

function HeaderAlerts({ snapshot, moveCount, l, time, openDevice, onService, allOffline, allMoves, addressHistory }) {
  const count = snapshot.counts?.offline || 0;
  const recent = snapshot.moves?.recent || [];
  if (!count && !moveCount && !recent.length) return null;
  const moves = moveCount ? (snapshot.service_events || []).filter(e=>e.service==='ip_changed')
    .sort((a,b)=>b.since-a.since).slice(0,4) : [];
  const briefTime=stamp=>{
    const date=new Date(stamp*1000);
    return date.toDateString()===new Date().toDateString() ? date.toLocaleTimeString('en-GB') : date.toLocaleDateString('en-GB');
  };
  return <div className="z-header-alerts">
    {count>0 && <HeaderMenu label={l('ניתוקים','Disconnected')} icon={Unplug} tone="z-disconnect" count={count}>
      {snapshot.offline_preview?.map(device=>
        <button key={device.id} onClick={()=>openDevice({...device,groups:[]})}>
          <span>
            <bdi>{device.name || device.ip}</bdi>
            {device.name && device.name!==device.ip && <small dir="ltr">{device.ip}</small>}
          </span>
          {device.last_check>0 && <small title={l('בדיקה אחרונה','Last check')+' · '+time(device.last_check)}>
            {l('בדיקה אחרונה','Last check')} <bdi dir="ltr">{briefTime(device.last_check)}</bdi>
          </small>}
        </button>)}
      <button className="z-alert-all" onClick={allOffline}>{l('כל ההתקנים המנותקים','All disconnected devices')}<ArrowLeft size={15}/></button>
    </HeaderMenu>}
    {(moveCount>0 || recent.length>0) && <HeaderMenu label={l('שינוי כתובת IP','IP address changed')} icon={ArrowRightLeft} tone="z-move" count={moveCount + (recent[0]?.total || 0)}>
      {recent.length>0 && <>
        <strong className="z-alert-title">{l('עודכן אוטומטית ביממה האחרונה','Updated automatically in the last 24h')}</strong>
        {recent.map(e=><button key={e.id} onClick={()=>addressHistory(e.host)}>
          <span><bdi>{e.name}</bdi><small dir="ltr">{e.old_ip+' → '+e.new_ip}</small></span>
          <small title={time(e.stamp)}><bdi dir="ltr">{briefTime(e.stamp)}</bdi></small>
        </button>)}
        {moveCount>0 && <strong className="z-alert-title">{l('ממתינים לאישור','Pending approval')} · {moveCount}</strong>}
      </>}
      {moves.map(e=>
        <button key={e.id} onClick={()=>onService(e.case_id)}>
          <span>
            <bdi>{e.hosts?.[e.hostids?.[0]] || e.name}</bdi>
            {e.old_ip && e.new_ip && <small dir="ltr">{e.old_ip+' → '+e.new_ip}</small>}
            {e.move_state && <small>{moveLabel(e.move_state,l)}</small>}
          </span>
          {e.since>0 && <small title={time(e.since)}><bdi dir="ltr">{briefTime(e.since)}</bdi></small>}
        </button>)}
      {!moves.length && moveCount>0 && snapshot.moves.name && <button onClick={allMoves}><bdi>{snapshot.moves.name}</bdi></button>}
      {moveCount>0 && <button className="z-alert-all" onClick={allMoves}>{l('כל שינויי ה־IP','All IP changes')}<ArrowLeft size={15}/></button>}
      {recent.length>0 && <button className="z-alert-all" onClick={()=>addressHistory()}>{l('היסטוריית כתובות','Address history')}<ArrowLeft size={15}/></button>}
    </HeaderMenu>}
  </div>;
}

function usePreference(key, initial) {
  const [value, setValue] = useState(() => localStorage.getItem(key) || initial);
  useEffect(() => {
    localStorage.setItem(key, value);
  }, [key, value]);
  return [value, setValue];
}

function chime(context, tone) {
  if(!context || !tone || tone==='off')return;
  const osc=context.createOscillator(), gain=context.createGain(), t=context.currentTime;
  osc.frequency.value=tone==='alarm'?740:523;
  osc.frequency.setValueAtTime(tone==='alarm'?988:659,t+0.14);
  gain.gain.setValueAtTime(0.001,t);
  gain.gain.exponentialRampToValueAtTime(0.065,t+0.025);
  gain.gain.exponentialRampToValueAtTime(0.001,t+0.5);
  osc.connect(gain); gain.connect(context.destination); osc.start(t);osc.stop(t+0.51);
}

export default function ZabbixWorkspace() {
  const [language, setLanguage] = usePreference('homeii-engine-language', 'he');
  const l = (he, en) => (language === 'he' ? he : en);
  const [auth, setAuth] = useState(null);
  const profileKey = 'homeii-desk-' + (auth?.user?.username || '');
  const [profile, setProfile] = useState({});
  useEffect(() => {
    let prefs = {};
    try {
      prefs = JSON.parse(localStorage.getItem(profileKey) || '{}') || {};
    } catch {
      /* Reset unreadable local preferences. */
    }
    setProfile(prefs);
    if (prefs.layout) changeLayout(prefs.layout);
    if (prefs.view) setView(prefs.view);
  }, [profileKey]);
  const [config, setConfig] = useState(null);
  const [tab, setTab] = useState('control');
  const [showMoves, setShowMoves] = useState(0);
  const [panel, setPanel] = useState('overview');
  const [serviceCase, setServiceCase] = useState(null);
  const [snapshot, setSnapshot] = useState(null);
  const [discovery, setDiscovery] = useState(null);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('');
  const [page, setPage] = useState(1);
  const [readError, setError] = useState('');
  const [actionError, setActionError] = useState('');
  const error = actionError || readError;
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [tick, setTick] = useState(Date.now());
  const [reload, setReload] = useState(0);
  const [modal, setModal] = useState(null);
  const [theme, setTheme] = usePreference(
    'homeii-engine-theme',
    window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
  );
  const [view, setView] = usePreference('homeii-engine-categories', 'tiles');
  const [layout, changeLayout] = usePreference('homeii-engine-layout', 'tiles');
  const [group, setGroup] = useState(null);
  const [viewport, resize] = useState([window.innerWidth,window.innerHeight]);
  useEffect(()=>{
    const measure=()=>resize([window.innerWidth,window.innerHeight]);
    window.addEventListener('resize',measure);
    return ()=>window.removeEventListener('resize',measure);
  },[]);
  const [width,height]=viewport;
  const columns=width>=1150 ? 4 : width>=760 ? 3 : 2;
  const available = height - (width>=1150 ? 333 : 395);
  const pageSize = width<760 ? 8 : layout==='list' ? Math.max(3,Math.floor(available/88)) :
    columns * Math.max(1,Math.floor(available/165));
  const [categoryPage, setCategoryPage] = useState(1);
  const inventoryKey = JSON.stringify([group, filter, search, page, pageSize]);
  const focus = modal?.device?.id || '';
  const setLayout = (v) => {
    changeLayout(v);
    setPage(1);
  };
  const [history, setHistory] = useState(null);
  const seenEvents = useRef(null);
  const [notifications, setNotifications] = useState(() => localStorage.getItem('homeii-notifications') === '1');
  const [fullScreen, setFullScreen] = useState(false);
  const [rotate, setRotate] = useState(false);
  const audio = useRef(null);
  function sound(tone, preview=true) {
    if(!tone || tone==='off')return;
    try {
      audio.current ??= new AudioContext();
      const ctx=audio.current;
      ctx.resume().then(()=>{if(preview)chime(ctx,tone);}).catch(()=>setActionError('sound_unavailable'));
    } catch {setActionError('sound_unavailable');}
  }
  useEffect(()=>{
    if (!profile.sound || profile.sound==='off') return;
    // Browsers require a fresh user gesture to resume sound after reloading the desk.
    function unlock(){
      remove();
      if(audio.current?.state!=='running')sound(profile.sound,false);
    }
    function remove(){
      window.removeEventListener('pointerdown',unlock);
      window.removeEventListener('keydown',unlock);
    }
    window.addEventListener('pointerdown',unlock);
    window.addEventListener('keydown',unlock);
    return remove;
  },[profile.sound]);
  useEffect(()=>()=>{audio.current?.close();},[]);
  useEffect(()=>{
    if(!fullScreen || !navigator.wakeLock)return;
    let active=true, lock;
    async function request(){
      if(document.hidden || (lock && !lock.released))return;
      try {
        const next=await navigator.wakeLock.request('screen');
        if(active)lock=next;
        else await next.release();
      } catch { /* Some embedded browsers do not grant screen wake locks. */ }
    }
    request();
    document.addEventListener('visibilitychange',request);
    return ()=>{active=false;document.removeEventListener('visibilitychange',request);lock?.release().catch(()=>{});};
  },[fullScreen]);
  const [trail, setTrail] = useState([]);
  useEffect(() => {
    const sync = () => setFullScreen(document.fullscreenElement === document.documentElement);
    document.addEventListener('fullscreenchange', sync);
    return () => document.removeEventListener('fullscreenchange', sync);
  }, []);
  const exitFullScreen = useCallback(() => {
    setFullScreen(false);
    if (document.fullscreenElement === document.documentElement) {
      document.exitFullscreen?.().catch(() => setFullScreen(true));
    }
  }, []);
  function toggleFullScreen() {
    if (fullScreen) return exitFullScreen();
    setRotate(false);
    setFullScreen(true);
    // Embedded HA panels may disallow the fullscreen API. Keep the expanded app layout.
    if (document.fullscreenEnabled && document.documentElement.requestFullscreen) {
      document.documentElement.requestFullscreen().catch(() => {});
    }
  }
  useEffect(() => {
    if (!fullScreen || modal) return;
    const escape = (event) => {
      if (event.key === 'Escape' && !event.defaultPrevented) exitFullScreen();
    };
    document.addEventListener('keydown', escape);
    return () => document.removeEventListener('keydown', escape);
  }, [fullScreen, modal, exitFullScreen]);
  const admin = auth?.user?.role === 'admin';
  const operator = admin || auth?.user?.role === 'user';
  const canAcknowledge = admin || (operator && auth?.user?.can_manage_alerts);
  const defaultDesk=admin?'installer':(canAcknowledge || auth?.user?.role==='control')?'operator':'simple';
  const desk=profile.desk && profile.desk!=='auto' && (profile.desk!=='installer'||admin)?profile.desk:defaultDesk;
  const explain = (code) =>
    (errors[code] || [
      'הפעולה לא הושלמה. בדוק את החיבור ונסה שוב.',
      'The request failed. Check the connection and retry.',
    ])[language === 'he' ? 0 : 1];
  const close = useCallback(() => {
    setModal(null);
    setHistory(null);
    setActionError('');
  }, []);
  const loadSession = useCallback(async () => {
    try {
      setAuth(await api('/auth/session'));
    } catch {
      setAuth({ authenticated: false });
    }
  }, []);
  useEffect(() => {
    loadSession();
  }, [loadSession]);
  useEffect(() => {
    const expired = () => {
      setAuth({ authenticated: false });
      setSnapshot(null);
      setDiscovery(null);
      setConfig(null);
      setTab('control');
      exitFullScreen();
      setTrail([]);
      setGroup(null);
      setPage(1);
      setFilter('');
      setSearch('');
      close();
      seenEvents.current = null;
    };
    addEventListener('homeii-session-expired', expired);
    return () => removeEventListener('homeii-session-expired', expired);
  }, [close, exitFullScreen]);
  useEffect(() => {
    document.documentElement.dir = language === 'he' ? 'rtl' : 'ltr';
    document.documentElement.lang = language;
    document.documentElement.dataset.theme = theme === 'light' ? 'light' : 'granite';
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute('content', theme === 'light' ? '#f4f3f2' : '#181719');
  }, [language, theme]);
  useEffect(() => {
    if (!auth?.authenticated) return;
    let cancelled = false;
    const read = async () => {
      try {
        const value = await api('/engine/config');
        if (!cancelled) setConfig(value);
      } catch (e) {
        if (!cancelled) setError(e.message);
      }
    };
    read();
    const timer = setInterval(read, 15000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [auth?.authenticated, reload]);
  useEffect(() => {
    if (!auth?.authenticated || !config?.configured) return;
    let cancelled = false,
      running = false;
    const read = async () => {
      if (running) return;
      running = true;
      try {
        const params = new URLSearchParams({ search, state: filter, page: String(page), limit: String(pageSize) });
        if (group !== null) params.set('group', group);
        if (focus) params.set('focus', focus);
        const value = await api(`/engine/devices?${params}`);
        if (!cancelled) {
          setSnapshot({ ...value, inventoryKey });
          setError(value.error || '');
          const max = Math.max(1, Math.ceil(value.total / pageSize));
          if (page > max) setPage(max);
        }
      } catch (e) {
        if (!cancelled) {
          setError(e.message);
          setSnapshot((old) => old && { ...old, stale: true });
        }
      } finally {
        running = false;
      }
    };
    const initial = setTimeout(read, 200);
    const timer = setInterval(read, 15000);
    return () => {
      cancelled = true;
      clearTimeout(initial);
      clearInterval(timer);
    };
  }, [auth?.authenticated, config?.configured, search, filter, group, page, pageSize, focus, reload]);
  useEffect(() => {
    if (!admin || !config?.configured || !['control', 'setup', 'devices'].includes(tab) || modal) return;
    let cancelled = false,
      pending = false;
    async function read() {
      if (pending) return;
      pending = true;
      try {
        const data = await api('/engine/discovery?summary=true');
        if (!cancelled) setDiscovery(data);
      } catch {
        if (!cancelled) setDiscovery(null);
      } finally {
        pending = false;
      }
    }
    read();
    const timer = setInterval(read, 30000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [admin, config?.configured, tab, modal, reload]);
  useEffect(() => {
    const timer = setInterval(() => setTick(Date.now()), 5000);
    return () => clearInterval(timer);
  }, []);
  useEffect(() => {
    if (!modal?.device) return;
    let cancelled = false;
    setHistory(null);
    const read = () =>
      api(`/engine/hosts/${modal.device.id}/history`)
        .then((value) => {
          if (!cancelled) setHistory(value);
        })
        .catch((e) => {
          if (!cancelled) setHistory({ error: e.message });
        });
    read();
    const timer = setInterval(read, 30000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [modal]);
  const act = async (action, success) => {
    setBusy(true);
    setActionError('');
    setNotice('');
    try {
      const result = await action();
      setNotice(typeof success === 'function' ? success(result) : success || '');
      setReload((n) => n + 1);
      return true;
    } catch (e) {
      setActionError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  const post = useCallback((path, body = {}) => api(path, { method: 'POST', body: JSON.stringify(body) }), []);
  const add = (source = 'manual') => {
    setNotice('');
    setModal({ add: source });
  };
  const stale = Boolean(snapshot?.stale || (snapshot?.updated_at && tick / 1000 - snapshot.updated_at > 45));
  const time = (value) =>
    value ? new Date(value * 1000).toLocaleString(language === 'he' ? 'he-IL' : 'en-GB') : '—';
  const stateName = (state) =>
    (labels[state] ||
      (state === 'unstable'
        ? ['לא יציב', 'Unstable']
        : state === 'warn'
          ? ['אירוע פתוח', 'Active incident']
          : labels.unknown))[language === 'he' ? 0 : 1];
  const counts = snapshot?.counts || {};
  const events = snapshot?.events || [];
  const incidents = canAcknowledge && snapshot?.service_events?.length
    ? [...events, ...snapshot.service_events]
    : events;
  const incidentCount = incidents.filter(e=>!e.related_to).length;
  const serviceCount = (snapshot?.guard_count || 0) - (snapshot?.grouped_count || 0);
  const health = snapshot?.monitor_health;
  const healthTone = stale || !snapshot || health?.state==='starting' ? 'z-unknown'
    : health?.state==='partial' ? 'z-warn' : 'z-online';
  const healthText = healthTone==='z-unknown' ? l('ממתינים למדידה','Waiting for current data')
    : healthTone==='z-warn' ? l('ניטור חלקי','Partial monitoring') : l('הניטור פעיל','Monitoring live');
  useEffect(() => {
    if (!snapshot || stale) return;
    const ids = new Set(events.map((e) => e.id + '-' + Number(!!e.escalated)));
    const feed = snapshot.browser_feed;
    if (seenEvents.current) {
      const messages = Array.isArray(feed)
        ? feed.filter((n) => n.seq > seenEvents.current.seq)
        : events
            .filter(
              (e) => !seenEvents.current.ids.has(e.id + '-' + Number(!!e.escalated)) && !e.suppressed && !e.related_to
            )
            .map((e) => ({ ...e, detail: e.name }));
      if(messages.some(e=>e.action!=='recovered')) chime(audio.current,profile.sound);
      const alerts = messages.length>2 ? [{id:'summary',detail:messages.length+' '+l('עדכונים במרכז התקלות','incident updates')}] : messages;
      if(notifications && typeof Notification!=='undefined' && Notification.permission==='granted')alerts.forEach((e) => {
        const title =
          e.action === 'recovered' ? l('נפתרה', 'Recovered') : e.action === 'escalate' ? l('הסלמה', 'Escalated') : '';
        try {
          new Notification('HOMEii ' + title, { body: e.detail, tag: 'homeii-' + e.id });
        } catch {
          setNotifications(false);
        }
      });
    }
    seenEvents.current = { ids, seq: feed?.at(-1)?.seq || seenEvents.current?.seq || 0 };
  }, [snapshot, stale, notifications, events,profile.sound]);
  const categories = snapshot?.categories || [];
  const groups = orderedGroups(snapshot?.groups || [], categories);
  const rotationPages = tab==='control' && view==='tiles' ? Math.ceil(groups.length/6) :
    tab==='devices' ? Math.ceil((snapshot?.total || 0)/pageSize) : 0;
  useEffect(()=>{
    if(!fullScreen || !rotate || modal || busy || stale || rotationPages<2 || search)return;
    const timer=setInterval(()=>{
      if(document.hidden || ['INPUT','SELECT','TEXTAREA'].includes(document.activeElement?.tagName))return;
      const advance=current => current>=rotationPages?1:current+1;
      if(tab==='control')setCategoryPage(advance);
      else setPage(advance);
    },15000);
    return ()=>clearInterval(timer);
  },[fullScreen,rotate,modal,busy,stale,rotationPages,search,tab]);
  const styles = new Map(categories.map(g=>[g.name,g]));
  const devices = snapshot?.inventoryKey === inventoryKey ? snapshot.devices : [];
  const selected =
    modal?.device &&
    (devices.find((d) => d.id === focus) ||
      (snapshot?.focused?.id === focus
        ? snapshot.focused
        : { ...modal.device, status: 'unknown', latency_ms: null, loss_percent: null }));
  const groupName = (name) => styles.get(name)?.label || name || l('ללא קטגוריה', 'Ungrouped');
  function saveProfile(prefs) {
    localStorage.setItem(profileKey, JSON.stringify(prefs));
    setProfile(prefs);
    close();
  }
  const countName = (key) =>
    ({
      total: l('התקנים בניטור', 'Monitored devices'),
      online: l('זמינים', 'Online'),
      offline: l('ללא מענה', 'Offline'),
      paused: l('מושהים', 'Paused'),
    })[key] || stateName(key);
  function navigate(key, category = null, state = '') {
    if (key !== tab || group !== category || state !== filter || search || page !== 1) {
      const previous = { tab, group, filter, search, page, showMoves, serviceCase, categoryPage };
      setTrail((stack) => [...stack.slice(-19), previous]);
    }
    setActionError('');
    setShowMoves(0);
    setServiceCase(null);
    setTab(key);
    setGroup(category);
    setFilter(state);
    setSearch('');
    setPage(1);
    setNotice('');
  }
  function back() {
    const previous = trail.at(-1);
    if (!previous) return;
    setTrail((stack) => stack.slice(0, -1));
    setTab(previous.tab);
    setGroup(previous.group);
    setFilter(previous.filter);
    setSearch(previous.search);
    setPage(previous.page);
    setCategoryPage(previous.categoryPage);
    setShowMoves(previous.showMoves);
    setServiceCase(previous.serviceCase);
    setActionError('');
    setNotice('');
  }
  const backToDialog = modal?.parent ? () => {
    setModal(modal.parent);
    if(modal.parent.device)setPanel(modal.returnPanel || 'overview');
    setHistory(null);
    setActionError('');
    setNotice('');
  } : undefined;
  function onFilter(field, value) {
    ({ group: setGroup, state: setFilter, search: setSearch })[field](value);
    setPage(1);
  }
  const openDevice = (device, section = 'overview') => {
    setNotice('');
    setActionError('');
    setPanel(section);
    setModal({ device, parent: modal?.classify || modal?.add || modal?.device ? modal : null, returnPanel:panel });
  };
  const onDevice = (id) =>
    openDevice(
      devices.find((d) => d.id === id) || {
        id,
        name: incidents.find((e) => e.hosts?.[id])?.hosts[id] || '#' + id,
        groups: [],
      }
    );
  const onService = (id) => {
    close();
    navigate('guard');
    setServiceCase(id);
  };
  const onAck = (id) =>
    act(() => post(`/engine/events/${id}/acknowledge`), l('האירוע סומן בטיפול', 'Incident acknowledged'));
  const save = (id, body) =>
    act(() => post('/engine/events/' + id + '/acknowledge', body), l('הטיפול עודכן', 'Handoff saved'));
  const nav = [
    [LayoutGrid, 'control', l('חדר בקרה', 'Control room')],
    [Server, 'devices', l('התקנים', 'Devices')],
    [Bell, 'events', l('תקלות', 'Events')],
    ...(admin && config?.configured ? [[Network, 'lan', l('רשת', 'Network')]] : []),
    ...(config?.configured ? [[ShieldCheck, 'guard', l('אבטחה', 'Security')]] : []),
    [ChartNoAxesCombined, 'reports', l('סטטיסטיקות', 'Reports')],
    ...(admin
      ? [
          [Activity, 'tools', l('אבחון', 'Diagnostics')],
          [Settings, 'setup', l('הגדרות', 'Setup')],
        ]
      : []),
  ];
  const compactNav = width < 720 && nav.length > 4;
  const more = compactNav ? nav.slice(3) : [];
  const extra = more.find(([,key])=>tab===key);
  const navButton = ([Icon,key,name])=>(
    <button key={key} onClick={()=>navigate(key)} aria-current={tab===key?'page':undefined}>
      <Icon size={17}/><span>{name}</span>
      {key==='events' && !stale && incidentCount>0 && <b>{incidentCount}{(snapshot?.events_truncated || snapshot?.services_truncated)?'+':''}</b>}
      {key==='guard' && !stale && serviceCount>0 && <b>{serviceCount}</b>}
    </button>
  );
  const moveCount = canAcknowledge ? snapshot?.moves?.count || 0 : 0;
  const rootClass = `z-workspace z-${theme} ${fullScreen ? 'z-full-screen' : ''}`;
  const screenLabel = fullScreen ? l('יציאה ממסך מלא', 'Exit full screen') : l('מסך מלא', 'Full screen');
  const importButton = admin && tab==='devices' && (
    <button className="z-import-csv" onClick={()=>add('csv')}><Upload size={16}/>{l('ייבוא CSV','Import CSV')}</button>
  );
  const viewLabel = l('התצוגה שלי', 'My view');
  const viewButton = <button aria-label={viewLabel} title={viewLabel} onClick={() => setModal({ profile: true })}>
    <SlidersHorizontal size={17} />{width<480 && viewLabel}
  </button>;
  const compactFull = width<410 && !fullScreen;
  const screenButton = <button className="z-full-toggle" title={screenLabel} aria-label={screenLabel}
    aria-pressed={fullScreen} onClick={toggleFullScreen}>
    {fullScreen ? <Minimize size={17}/> : <Maximize size={17}/>}
    {(fullScreen || compactFull) && <span>{screenLabel}</span>}
  </button>;
  if (!auth)
    return (
      <div className={rootClass}>
        <div className="z-loading">HOMEii</div>
      </div>
    );
  if (!auth.authenticated)
    return (
      <div className={rootClass}>
        <AuthScreen setupRequired={auth.setup_required} onAuthenticated={loadSession} />
      </div>
    );
  return (
    <div className={rootClass} dir={language === 'he' ? 'rtl' : 'ltr'}>
      <IconPreferences.Provider value={{...Object.fromEntries(categories.filter(c=>c.icon).map(c=>['icon.'+c.name,c.icon])),...profile}}>
      <header className="z-top">
        <div className="z-navigation-start">
          <button className="z-brand" dir="ltr" aria-label="HOMEII NETWORK MONITOR PRO" title="HOMEII NETWORK MONITOR PRO" onClick={() => navigate('control')}>
            HOME<span>II</span><b>PRO</b>
          </button>
          {trail.length>0 && (
            <button className="z-go-back" onClick={back} aria-label={l('חזרה','Back')}
              title={l('חזרה אל ','Back to ')+nav.find(([,key])=>key===trail.at(-1).tab)?.[2]}>
              <ArrowLeft size={17}/>
            </button>
          )}
        </div>
        {!fullScreen && (
          <nav className="z-nav" aria-label={l('ניווט ראשי', 'Main navigation')}>
            {(compactNav?nav.slice(0,3):nav).map(navButton)}
            {compactNav && <HeaderMenu label={extra?.[2]||l('עוד','More')} icon={ChevronDown} showLabel current={!!extra}>
              {more.map(navButton)}
            </HeaderMenu>}
          </nav>
        )}
        <div className="z-top-actions">
          {!stale && config?.configured && snapshot && <HeaderAlerts
            {...{snapshot,moveCount,l,time,openDevice,onService}}
            allOffline={()=>navigate('devices',null,'offline')}
            addressHistory={host=>setModal({timeline:true, addresses:true, host})}
            allMoves={()=>{navigate('guard');setShowMoves(showMoves+1);}}/>}
          {!compactFull && screenButton}
          {!fullScreen && width>=480 && viewButton}
          {!fullScreen && <HeaderMenu label={l('אפשרויות','Options')} icon={Ellipsis}>
            {compactFull && screenButton}
            {width<480 && viewButton}
            <button onClick={()=>setTheme(theme==='light'?'dark':'light')}>
              {theme==='light'?<Moon size={17}/>:<Sun size={17}/>}
              {theme==='light'?l('מצב כהה','Dark mode'):l('מצב בהיר','Light mode')}
            </button>
            <button onClick={()=>setLanguage(language==='he'?'en':'he')}>
              <Languages size={17}/>{language==='he'?'English':'עברית'}
            </button>
            <button onClick={async()=>{
              if(await act(()=>post('/auth/logout')))window.dispatchEvent(new Event('homeii-session-expired'));
            }}><LogOut size={17}/>{l('יציאה','Sign out')}</button>
          </HeaderMenu>}
        </div>
      </header>
      <main className="z-main z-stack" data-view={tab} data-desk={desk}>
        {error && (
          <div className="z-warning" role="alert">
            <CircleHelp size={20} />
            <span>
              <strong>
                {stale ? l('הניטור אינו זמין', 'Monitoring unavailable') : l('נדרשת בדיקה', 'Attention required')}
              </strong>
              {explain(error)}
            </span>
            <button onClick={() => setReload((n) => n + 1)}>{l('נסה שוב', 'Retry')}</button>
          </div>
        )}
        {stale && !error && (
          <div className="z-warning" role="alert">
            {l(
              'הנתונים אינם עדכניים. המצב האחרון אינו אישור לתקינות.',
              'Data is stale. Last known state is not proof of availability.'
            )}
          </div>
        )}
        {notice && (
          <div className="z-notice" role="status">
            <Check size={17} />
            {notice}
            <button aria-label={l('סגירה', 'Dismiss')} onClick={() => setNotice('')}>
              <X size={16} />
            </button>
          </div>
        )}

        {config && !config.configured && tab !== 'setup' && (
          <section className="z-welcome">
            <ShieldCheck size={36} />
            <h1>
              {config?.local_bundle
                ? l('מכינים את מנוע הניטור המקומי', 'Preparing your local monitoring engine')
                : l('מחברים את הרשת לתמונה אחת ברורה', 'Bring your network into focus')}
            </h1>
            <p>
              {config?.local_bundle
                ? l(
                    'בהפעלה הראשונה מוקמים מסד הנתונים והמנוע באופן אוטומטי. העמוד יתעדכן כשהמערכת תהיה מוכנה.',
                    'The database and engine are initialized automatically on first start. This page updates when ready.'
                  )
                : l(
                    'התוסף המלא כולל מנוע מקומי. לחיבור לשרת קיים, הזן את פרטי החיבור בהגדרה.',
                    'The full add-on includes a local engine. To connect an existing server, enter its details in Setup.'
                  )}
            </p>
            {admin && (
              <button onClick={() => navigate('setup')}>
                {l('הגדרת חיבור', 'Connection setup')}
                <ArrowLeft size={16} />
              </button>
            )}
          </section>
        )}
        {tab === 'setup' && admin ? (
          <EngineSettings
            appearance={{...profile,language,theme,layout,view}}
            restored={(prefs)=>{
              if(prefs){
                const {language:lang,theme:mode,...display}=prefs;
                if(lang) setLanguage(lang);
                if(mode) setTheme(mode);
                if(display.view) setView(display.view);
                if(display.layout) setLayout(display.layout);
                saveProfile({...profile,...display});
              }
              setReload(n=>n+1);
            }}
            {...{setBusy, explain, groups, categories, time}}
            discovery={discovery}
            connected={Boolean(snapshot?.updated_at && !stale && config?.active)}
            {...{
              l,
              config,
              language,
              setLanguage,
              theme,
              setTheme,
              layout,
              setLayout,
              notifications,
              setNotifications,
              busy,
              act,
              post,
              add,
              setError,
              stale,
            }}
            user={auth.user}
          />
        ) : tab === 'lan' && config?.configured && admin ? (
          <NetworkDashboard {...{l,reload,stale,onDevice}}/>
        ) : tab === 'guard' && config?.configured ? (
          <GuardCenter key={showMoves}
            showMoves={showMoves}
            serviceCase={serviceCase}
            clearServiceCase={()=>setServiceCase(null)}
            {...{
              l,
              language,
              admin,
              canAcknowledge,
              time,
              post,
              act,
              busy,
              reload,
              openDevice,
              add,
              navigate,
              stale,
            }}
          />
        ) : tab === 'reports' || (tab === 'tools' && admin) ? (
          <EngineOperations {...{ tab, language, l, stateName, stale, groups, devices, onDevice }} user={auth.user} />
        ) : (
          config?.configured && (
            <>
              <div className={admin && tab==='devices' ? 'z-between z-inventory-bar' : 'z-between'}>
                <div className="z-live">
                  {health ? <button className="z-health-trigger" onClick={()=>setModal({health:true})}
                    aria-label={l('בריאות הניטור','Monitoring health')+' · '+healthText} aria-haspopup="dialog">
                    <i className={healthTone}/>{healthText}<Activity size={14}/>
                  </button> : <><i className={healthTone}/>{healthText}</>}
                  <bdi title={time(snapshot?.updated_at)}>{importButton && width<=640 && snapshot?.updated_at
                    ? new Date(snapshot.updated_at*1000).toLocaleTimeString('en-GB') : time(snapshot?.updated_at)}</bdi>
                  <button aria-label={l('רענון', 'Refresh')} onClick={() => setReload((n) => n + 1)}>
                    <RefreshCw size={16} />
                  </button>
                </div>
                {width<1024 && importButton}
                {tab==='events' && canAcknowledge && <button className="z-open-log" onClick={()=>setModal({timeline:true})}>{l('ציר זמן','Timeline')}</button>}
                {fullScreen && rotationPages>1 && !search && (
                  <button aria-pressed={rotate} onClick={()=>setRotate(!rotate)}>
                    {rotate?l('עצירת מעבר אוטומטי','Stop rotation'):l('מעבר אוטומטי · 15 שניות','Rotate every 15 seconds')}
                  </button>
                )}
                {tab==='control' && desk==='operator' && !stale && snapshot && (
                  <button className="z-shift" onClick={()=>navigate('events')}>
                    <Bell size={16}/>{l('ממתינות לטיפול','Pending')} · {incidents.filter(e=>!e.related_to && !e.suppressed && !e.acknowledged).length}
                  </button>
                )}
                {admin && (tab==='devices' || (tab==='control' && desk==='installer' && !fullScreen)) && (
                  <div className="z-between">
                    {tab === 'devices' && (
                      <button disabled={busy || stale} onClick={() => setModal({ classify: true })}>
                        {l('זיהוי וסיווג מחדש', 'Identify and classify')}
                      </button>
                    )}
                    {tab === 'devices' && (
                      <button disabled={busy || stale} onClick={() => setModal({ bulk: true })}>
                        <ListChecks size={16} />
                        {l('עריכה מרוכזת', 'Bulk edit')}
                      </button>
                    )}
                    <button onClick={()=>add('video')}><Radar size={16}/><bdi>ONVIF / SADP</bdi></button>
                    {width>=1024 && importButton}
                    <button className="z-primary" onClick={() => add()}>
                      <Plus size={17} />
                      {l('הוספה ידנית', 'Add device')}
                    </button>
                  </div>
                )}
              </div>
              {admin && !stale && (tab==='devices'||(tab==='control' && desk==='installer' && !fullScreen)) && discovery?.pending > 0 && (
                <button className="z-pending" onClick={() => add('discovery')}>
                  <Radar size={18} />
                  <strong>
                    {discovery.pending}
                    {discovery.truncated ? '+' : ''} {l('התקנים ממתינים לאישור', 'devices awaiting approval')}
                  </strong>
                  {discovery.host_ip && <small>Home Assistant · <bdi>{discovery.host_ip}</bdi></small>}
                  <span>{l('בחירה לניטור', 'Review devices')}</span>
                </button>
              )}
              {!snapshot && !error && (
                <div className="z-empty" role="status">
                  {l('טוען נתונים…', 'Loading measurements…')}
                </div>
              )}
              {snapshot && tab === 'control' && (
                <>
                  <div className="z-counts">
                    {['total', 'online', 'offline', 'unknown', 'maintenance', 'paused']
                      .filter((key) => counts[key] || key === 'total')
                      .map((key) => (
                        <button
                          key={key}
                          className={'z-' + (stale ? 'unknown' : key)}
                          onClick={() => navigate('devices', null, key === 'total' ? '' : key)}
                        >
                          <strong>{stale ? '—' : counts[key]}</strong>
                          {countName(key)}
                        </button>
                      ))}
                  </div>
                  {groups.length > 0 && (
                    <div className="z-stack z-home-categories" style={{ order: desk==='operator' || profile.first === 'events' ? 1 : 0 }}>
                      <Categories
                        {...{ snapshot, groups, stale, l, view, setView, groupName, categoryPage, setCategoryPage }}
                        openDevice={openDevice}
                        open={(name) => navigate('devices', name)}
                      />
                    </div>
                  )}
                </>
              )}
              {snapshot && (tab === 'control' || tab === 'events') && (
                <Incidents
                  key={tab}
                  {...{ stale, busy, onAck, onDevice, time, l, save }}
                  events={incidents}
                  onService={onService}
                  canAcknowledge={canAcknowledge}
                  compact={tab === 'control'}
                  compactSize={desk==='simple' || height<940 ? 2 : 4}
                  truncated={snapshot.events_truncated || (snapshot.services_truncated)}
                />
              )}
              {snapshot && (tab === 'devices' || (tab === 'control' && !groups.length)) && (
                <Devices
                  metric={profile.metric}
                  {...{
                    stale,
                    time,
                    l,
                    labels,
                    stateName,
                    groups,
                    group,
                    groupName,
                    search,
                    filter,
                    onFilter,
                    page,
                    layout,
                    setLayout,
                    events: incidents,
                  }}
                  rows={devices}
                  busy={busy}
                  checkGroup={admin ? () => act(
                    () => post('/engine/categories/check', { group }),
                    ({ queued, skipped }) => l('נשלחו לבדיקה', 'Checks queued') + ' · ' + queued +
                      (skipped ? ' · ' + l('דולגו', 'Skipped') + ' ' + skipped : '')
                  ) : undefined}
                  changeIcon={()=>setModal({categoryIcon:true})}
                  loading={!stale && snapshot.inventoryKey !== inventoryKey}
                  open={openDevice}
                  total={snapshot.inventoryKey === inventoryKey ? snapshot.total : 0}
                  size={pageSize}
                  onPage={setPage}
                />
              )}
            </>
          )
        )}
      </main>
      {modal?.categoryIcon && group!=null && (
        <Modal title={groupName(group)} close={close} l={l}>
          <form onSubmit={e=>{
            e.preventDefault();
            saveProfile({...profile,['icon.'+group]:new FormData(e.currentTarget).get('icon')});
          }}>
            <DeviceIconPicker l={l} group={group} device={{icon:profile['icon.'+group],groups:[group],name:group}} />
            <button className="z-primary">{l('שמירה בדפדפן שלי','Save in this browser')}</button>
          </form>
        </Modal>
      )}
      {modal?.health && <Modal title={l('בריאות הניטור','Monitoring health')} l={l} close={close}>
        <MonitorHealth {...{health,l,time,stale}}/>
      </Modal>}
      {modal?.timeline && canAcknowledge && <Modal wide title={l('ציר זמן','Timeline')} l={l} close={close}>
        <Timeline {...{time,l,reload}} addresses={modal.addresses} host={modal.host}/>
      </Modal>}
      {modal?.profile && (
        <Modal title={l('התצוגה שלי', 'My view')} close={close} l={l}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const prefs = Object.fromEntries(new FormData(e.currentTarget));
              sound(prefs.sound);
              saveProfile(prefs);
              setLayout(prefs.layout);
              setView(prefs.view);
            }}
          >
            <div className="z-pair">
              <label>{l('סביבת עבודה','Workspace')}
                <select name="desk" defaultValue={profile.desk || 'auto'}>
                  <option value="auto">{l('לפי תפקיד','By role')}</option>
                  {admin && <option value="installer">{l('מתקין','Installer')}</option>}
                  <option value="operator">{l('מוקד · תקלות תחילה','Operator · incidents first')}</option>
                  <option value="simple">{l('משתמש','User')}</option>
                </select>
              </label>
              <label>{l('צליל להתראה חדשה','New alert sound')}
                <select name="sound" defaultValue={profile.sound || 'off'} onChange={e=>sound(e.target.value)}>
                  <option value="off">{l('ללא צליל','Silent')}</option>
                  <option value="chime">{l('עדין','Chime')}</option>
                  <option value="alarm">{l('בולט','Alert')}</option>
                </select>
              </label>
            </div>
            <label>
              {l('ראשון בחדר הבקרה', 'Show first')}
              <select name="first" defaultValue={profile.first}>
                <option value="categories">{l('קטגוריות', 'Categories')}</option>
                <option value="events">{l('תקלות', 'Incidents')}</option>
              </select>
            </label>
            <label>
              {l('חדר בקרה', 'Control room')}
              <select name="view" defaultValue={view}>
                <option value="tiles">{l('אריחים', 'Tiles')}</option>
                {groups.length <= 6 && <option value="map">{l('מפה', 'Map')}</option>}
                <option value="links">{l('קשרים', 'Topology')}</option>
              </select>
            </label>
            <label>
              {l('תצוגת התקנים', 'Device layout')}
              <select name="layout" defaultValue={layout}>
                <option value="tiles">{l('אריחים', 'Tiles')}</option>
                <option value="list">{l('רשימה', 'List')}</option>
              </select>
            </label>
            <label>
              {l('מדד ראשי בהתקנים', 'Primary device metric')}
              <select name="metric" defaultValue={profile.metric}>
                <option value="latency">{l('זמן תגובה', 'Latency')}</option>
                <option value="loss">{l('אובדן מנות', 'Packet loss')}</option>
              </select>
            </label>
            <CategoryPicker {...{groups,l,profile}} />
            <button className="z-primary">
              {l('שמירה בדפדפן למשתמש שלי', 'Save for my account in this browser')}
            </button>
          </form>
        </Modal>
      )}
      {(modal?.classify || modal?.parent?.classify) && admin && (
        <Modal wide inactive={!modal.classify} title={l('זיהוי וסיווג מחדש', 'Identify and classify')} l={l} close={close} locked={busy}>
          <IdentityReview openDevice={openDevice} editSelection={ids=>setModal({bulk:true,ids,parent:modal})} {...{ l, post, busy, setBusy, explain }} refresh={() => setReload((n) => n + 1)} />
        </Modal>
      )}
      {modal?.bulk && admin && (
        <Modal back={backToDialog} title={l('עריכה מרוכזת', 'Bulk edit')} l={l} close={close} locked={busy}>
          <BulkEditor initialIds={modal.ids}
            {...{ l, close, groups, group, busy, setBusy, post, explain }}
            refresh={() => setReload((n) => n + 1)}
          />
        </Modal>
      )}
      {(modal?.add || modal?.parent?.add) && admin && (
        <Modal wide inactive={!modal.add} back={modal.template ? backToDialog : undefined} title={l('הוסף התקן', 'Add device')} close={close} locked={busy} l={l}>
          <AddDevices
            {...{ l, groups, group, time, post, explain, busy, setBusy }}
            key={(modal.template || modal.parent?.template)?.id || 'new'}
            template={modal.template || modal.parent?.template}
            source={modal.add || modal.parent.add}
            refresh={() => setReload((n) => n + 1)}
            configure={() => {
              close();
              navigate('setup');
            }}
            showInventory={(name, address = '') => {
              close();
              navigate('devices', name);
              setSearch(address);
            }}
            openDevice={openDevice}
          />
        </Modal>
      )}
      {selected && (
        <Modal wide back={backToDialog} title={selected.local_host && selected.name===selected.ip ? selected.reported_name : selected.name} close={close} locked={busy} l={l}>
          <div className="z-device-actions">
            <Switcher label={l('כרטיס התקן','Device panel')} value={panel} onChange={key=>{
              if(panel==='edit')setModal(prev=>({...prev,editing:true}));
              setPanel(key);
              const dialog=document.querySelector('.z-overlay:not([hidden]) .z-dialog');
              if(dialog) dialog.scrollTop=0;
            }} items={[
              ['overview',l('סקירה','Overview')],
              ['identity',l('זיהוי','Identity')],
              ['services',l('שירותים ומדדים','Services and metrics')],
              ...(canAcknowledge ? [['timeline',l('ציר זמן','Timeline')]] : []),
              ...(admin ? [['edit',l('עריכת התקן','Edit device')]] : []),
            ]}/>
            {operator && panel==='overview' && (
              <button disabled={busy || stale} onClick={()=>act(()=>post('/engine/hosts/'+selected.id+'/check'),l('הבדיקה נשלחה למנוע','Check queued'))}>
                <RefreshCw size={16} />{l('בדוק עכשיו','Check now')}
              </button>
            )}
          </div>
          {error && (
            <div className="z-warning" role="alert">
              {explain(error)}
            </div>
          )}
          {notice && (
            <div className="z-notice" role="status">
              {notice}
            </div>
          )}
          {panel==='overview' && !stale && (selected.identity_changed || selected.status==='paused' || selected.parent || selected.status==='offline') &&
            <div className="z-linked">
              {selected.parent && <button onClick={()=>onDevice(selected.parent)}>{l('פתיחת ההתקן במעלה הרשת','Open upstream device')}</button>}
              {admin && selected.paused && <button disabled={busy} onClick={()=>act(()=>post('/engine/hosts/'+selected.id+'/update',{paused:false}),l('הניטור חודש','Monitoring resumed'))}>{l('חדש ניטור','Resume monitoring')}</button>}
              {selected.identity_changed && <button onClick={()=>setPanel('identity')}>{l('בדיקת שינוי זהות','Review identity change')}</button>}
              {canAcknowledge && selected.status==='offline' && <button onClick={()=>setPanel('timeline')}>{l('מה השתנה','Recent changes')}</button>}
            </div>}
          <div hidden={panel!=='overview'}>
            <DeviceMonitor device={selected} events={incidents} {...{ history, stale, l, language, stateName, time, onService }} />
          </div>
          {panel==='identity' && <DeviceIdentity device={selected} l={l} admin={admin}
            review={()=>{
              setModal(prev=>({...prev, editing:true, recheck:(prev.recheck||0)+1}));
              setPanel('edit');
            }} edit={()=>setPanel('edit')}/>}
          {panel==='timeline' && canAcknowledge && <Timeline key={selected.id} host={selected.id} {...{time,l,reload}}/>}
          {panel==='services' && <div className="z-device-services">
            <DeviceServices key={selected.id} device={selected} {...{ l, language, time, post, act, busy, reload, stale }} admin={admin} />
            <Telemetry key={'metrics-'+selected.id} device={selected} admin={admin} {...{ l, stale, post, explain }} />
          </div>}
          {admin && (panel==='edit' || modal.editing) && <div hidden={panel!=='edit'}>
            {selected.status==='unknown' && !devices.some(d=>d.id===focus) && snapshot?.focused?.id!==focus ?
              <small>{l('ממתין לנתוני ההתקן','Waiting for device details')}</small> :
            <DeviceEditor key={selected.id} device={selected} busy={busy||stale} {...{groups,l,post,setBusy,explain}}
              clone={()=>setModal({add:'manual',template:selected,parent:modal,returnPanel:'edit'})}
              reviewed={modal.device.changes ? modal.device : null} recheck={modal.recheck}
              refresh={()=>setReload(n=>n+1)}
              save={async changes=>{
                if(!Object.keys(changes).length){close();return;}
                const message=changes.category ? l('הועבר לקטגוריה','Moved to')+' · '+changes.category : l('נשמר','Saved');
                if(await act(()=>post('/engine/hosts/'+selected.id+'/update',changes),message)) close();
              }}
              pause={()=>act(()=>post('/engine/hosts/'+selected.id+'/update',{paused:!selected.paused}),l('הניטור עודכן','Monitoring updated'))}
              trash={async()=>{if(await act(()=>post('/engine/recycle-bin/'+selected.id,{action:'trash',confirm:selected.ip}),l('הועבר לסל המחזור בהגדרות','Moved to recycle bin in Setup')))close();}}
              remove={async confirm=>{if(await act(()=>post('/engine/hosts/'+selected.id+'/delete',{confirm}),l('ההתקן נמחק','Device deleted')))close();}} />}
          </div>}
        </Modal>
      )}
      </IconPreferences.Provider>
    </div>
  );
}
