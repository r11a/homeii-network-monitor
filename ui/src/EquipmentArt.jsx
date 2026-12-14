import { createContext, useContext, useId, useState } from 'react';

const images = import.meta.glob('./hardware/*.webp', { eager: true, import: 'default' });
const choices = [
  ['recorder', 'מקליטים', 'Recorders', /recorder|[ndxh]vr|מקליט|הקלטות/i],
  ['intercom', 'אינטרקום', 'Intercom', /intercom|doorbell|door station|אינטרקום|פעמון/i],
  ['ptz', 'מצלמת PTZ', 'PTZ camera', /ptz|ממונעת/i],
  ['dome', 'מצלמת כיפה', 'Dome camera', /dome|כיפה/i],
  ['bullet', 'מצלמת צינור', 'Bullet camera', /bullet|צינור/i],
  ['turret', 'מצלמת Turret', 'Turret camera', /turret|eyeball/i],
  ['fisheye', 'מצלמת עין דג', 'Fisheye camera', /fish.?eye|עין דג/i],
  ['camera', 'מצלמות', 'Cameras', /cam|cctv|מצלמ|onvif|hikvision|dahua|reolink|provision.isr|\baxis [pmq]\d/i],
  ['router', 'נתבים', 'Routers', /router|modem|נתב|מודם|ראוטר|gateway/i],
  [
    'wifi',
    'נקודות גישה',
    'Access points',
    /wi ?fi|access.point|wireless|\b(?:uap|wap|aps?)(?:\d|\b)|\bu[67] (?:pro|lite)|mesh|אלחוט|נקוד(?:ה|ת|ות) גישה/i,
  ],
  ['switch', 'מתגים', 'Switches', /switch|מתג|poe/i],
  ['nas', 'אחסון', 'NAS', /\bnas\b|אחסון|איחסון|synology|qnap|storage/i],
  ['server', 'שרתים', 'Servers', /server|שרת|proxmox|\bnuc\b/i],
  ['tablet', 'טאבלטים', 'Tablets', /tablet|ipad|טאבלט/i],
  ['voip', 'טלפוניה', 'IP phones', /voip|ip phones?|sip phone|טלפוניה|טלפון קווי|טלפוני ip|מרכזי[הת]/i],
  ['laptop', 'מחשבים ניידים', 'Laptops', /laptop|notebook|macbook|מחשב(?:ים)? נייד/i],
  ['mobile', 'טלפונים', 'Phones', /mobile|phone|android|טלפו|סלול|ניידים|אייפון|סמארטפון/i],
  ['tv', 'טלוויזיות', 'TVs', /\btvs?\b|טלו+יז|טלויז|מסכי|television|smarttv|bravia/i],
  ['printer', 'מדפסות', 'Printers', /print|מדפס/i],
  ['compute', 'מחשוב ורשת', 'Computing and network', /מחשוב (?:ו?רשת|ותקשורת)|computing (?:and|&) network/i],
  ['desktop', 'מחשבים', 'Computers', /pc\b|computer|desktop|laptop|workstation|מחשב|מחשוב|עמד/i],
  ['alarm', 'אזעקות', 'Alarms', /alarm|risco|אזעק|פריצה/i],
  [
    'access',
    'בקרת כניסה',
    'Access control',
    /access control|בקרת כניסה|בקרת גישה|בקרות כניסה|קודנ|קורא כרטיס|קוראי|ביומטרי/i,
  ],
  ['door', 'דלתות ושערים', 'Doors and gates', /door|gates?\b|דלת|שער|מנעול/i],
  ['security', 'אבטחה', 'Security', /security|firewall|אבטחה|חומת אש|\block\b|מיגון/i],
  ['ups', 'אל פסק', 'UPS', /ups\b|אל.?פסק|אלפסק|סולל/i],
  ['wan', 'אינטרנט', 'Internet', /\bwan\b|אינטרנט|internet|ספק אינטרנט/i],
  ['cloud', 'ענן', 'Cloud', /cloud|ענן/i],
  ['light', 'תאורה', 'Lighting', /light|תאור|נורו/i],
  ['audio', 'שמע', 'Audio', /audio|רמקול|שמע|מגבר|sonos/i],
  ['media', 'מדיה', 'Media', /media|peripheral|ציוד היקפי|מדיה|וידאו|video|streamer|סטרימר/i],
  ['sensor', 'חיישנים', 'Sensors', /sensor|חייש|גלאי תנועה/i],
  ['hvac', 'מיזוג אוויר', 'HVAC', /hvac|air cond|מיזוג|מזגנ|מזגן|אקלים/i],
  ['controller', 'בקרים', 'Controllers', /controller|בקרים|^בקר$|בקר |knx|\bplc\b|home assistant|homeassistant/i],
  ['power', 'חשמל ואנרגיה', 'Power', /power|energy|electric|plug|חשמל|אנרגיה|שקע|טעינה/i],
  ['building', 'מבנים', 'Buildings', /buildings?|branches|מבנ|סניפ|אתרים/i],
  ['gaming', 'משחקים', 'Gaming', /gaming|games|console|xbox|playstation|משחקים|קונסול/i],
  ['smart', 'בית חכם', 'Smart home', /smart|iot|חכם|shelly|zigbee|esp32|sonoff|esphome|tasmota|אוטומציה/i],
  ['network', 'תקשורת', 'Network', /network|תקשורת|ציוד רשת|תשתיות|רשת/i],
  ['fire', 'גילוי אש', 'Fire detection', /גילוי אש|עשן|smoke|\bfire\b/i],
  [
    'unidentified',
    'לזיהוי',
    'Unidentified',
    /unknown|unidentified|לזיהוי|ללא קטגוריה|לא מזוה|ללא שיוך|ungrouped|uncategorized|^$/i,
  ],
  ['other', 'ציוד נוסף', 'Other', /.*/],
];
export const IconPreferences = createContext({});
const detect = (text) => {
  const label = text.trim().replace(/[_־-]+/g, ' ');
  return choices.find((row) => row[3].test(label))?.[0] || 'other';
};
function categoryArt(name, type) {
  const match = detect(name);
  return match === 'other' && type ? detect(type) : match;
}

export function CategoryPicker({ groups, l, profile }) {
  const [draft, set] = useState({});
  if (!groups.length) return null;
  return (
    <details>
      <summary>{l('אייקונים לקטגוריות', 'Category icons')}</summary>
      <div className="z-stack">
        {groups.map(({ name, equipment_type }) => {
          const field = 'icon.' + name;
          const value = draft[field] ?? profile[field] ?? '';
          return (
            <div className="z-between" key={field}>
              <div style={{ width: 72, flexShrink: 0 }}>
                <Hardware name={name} override={value || categoryArt(name, equipment_type)} small />
              </div>
              <label style={{ flex: 1 }}>
                {name || l('ללא קטגוריה', 'Ungrouped')}
                <select name={field} value={value} onChange={(e) => set({ ...draft, [field]: e.target.value })}>
                  <option value="">{l('זיהוי אוטומטי', 'Automatic')}</option>
                  {choices.map(([key, he, en]) => (
                    <option key={key} value={key}>
                      {l(he, en)}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          );
        })}
      </div>
    </details>
  );
}

export function IconChoice({l,value,onChange,disabled}) {
  return <label>
    {l('אייקון','Icon')}
    <select disabled={disabled} value={value} onChange={e=>onChange(e.target.value)}>
      <option value="">{l('אוטומטי','Automatic')}</option>
      {choices.map(([id,he,en])=><option key={id} value={id}>{l(he,en)}</option>)}
    </select>
  </label>;
}

export function DeviceIconPicker({ device, l, group }) {
  const [value, change] = useState(device.icon || '');
  const [query, search] = useState('');
  const [page, go] = useState(0);
  const icons = choices.filter(([key, he, en]) =>
    [key, he, en].join(' ').toLowerCase().includes(query.trim().toLowerCase())
  );
  const size = 8;
  const selected = choices.find(([key]) => key === value);
  const automatic = l('אוטומטי', 'Automatic');
  return (
    <div className="z-choose-icon">
      <input type="hidden" name="icon" value={value} />
      <div className="z-between">
        <Hardware
          device={device.id ? { ...device, groups: group ? [group] : device.groups, icon: value } : undefined}
          name={group}
          override={device.id ? undefined : value || categoryArt(group)}
          size={58}
        />
        <strong>
          {l('אייקון', 'Icon')} · {selected ? l(selected[1], selected[2]) : automatic}
        </strong>
        <button type="button" disabled={!value} onClick={() => change('')}>
          {automatic}
        </button>
      </div>
      <input
        type="search"
        aria-label={l('חיפוש אייקון', 'Find icon')}
        placeholder={l('חיפוש אייקון…', 'Find icon…')}
        value={query}
        onChange={(e) => {
          search(e.target.value);
          go(0);
        }}
      />
      <div className="z-icon-grid">
        {icons.slice(page * size, (page + 1) * size).map(([key, he, en]) => (
          <button
            key={key}
            type="button"
            aria-pressed={value === key}
            aria-label={l(he, en)}
            onClick={() => change(key)}
          >
            <Hardware override={key} size={46} />
            <span>{l(he, en)}</span>
          </button>
        ))}
      </div>
      {!icons.length && <small>{l('אין התאמות', 'No matches')}</small>}
      {icons.length > size && (
        <div className="z-between">
          <button type="button" disabled={!page} onClick={() => go(page - 1)}>
            {l('הקודם', 'Previous')}
          </button>
          <small dir="ltr">
            {page + 1} / {Math.ceil(icons.length / size)}
          </small>
          <button type="button" disabled={(page + 1) * size >= icons.length} onClick={() => go(page + 1)}>
            {l('הבא', 'Next')}
          </button>
        </div>
      )}
    </div>
  );
}

export function Hardware({ name = '', device, type, override, size, small = false }) {
  const prefs = useContext(IconPreferences);
  const groups = device?.groups || [name];
  const forced = override || device?.icon || groups.map((g) => prefs['icon.' + g]).find(Boolean);
  const text = device ? [device.shape, device.device_type, ...groups, device.name].join(' ') : name;
  const specific =
    device &&
    [device.shape, device.model, device.device_type === 'recorder' ? 'recorder' : '', device.name, device.device_type]
      .filter(Boolean)
      .map(detect)
      .find((k) => !['other', 'unidentified', 'network', 'smart', 'compute', 'media'].includes(k));
  let key = forced || specific || categoryArt(text, type);
  if (!choices.some(([id]) => id === key)) key = 'other';
  if (key === 'wifi' && device && !forced) {
    const variant = [/ceiling|תקרה/i, /tower|מגדל/i, null, /black|שחור/i, /mesh|רשת מבוזרת/i, /mini|מיני/i].findIndex(
      (re) => re?.test(text)
    );
    if (variant >= 0) key += '-' + variant;
  }
  const image = images['./hardware/' + key + '.webp'];
  return (
    <span
      className="z-art"
      style={
        size
          ? { display: 'inline-grid', placeItems: 'center', width: size, height: size }
          : small
            ? { height: 54 }
            : undefined
      }
      data-kind={key}
      aria-hidden="true"
    >
      {image ? (
        <img alt="" src={image} style={size ? { width: size, height: size, objectFit: 'contain' } : undefined} />
      ) : (
        <Product kind={key} />
      )}
    </span>
  );
}

function Product({ kind }) {
  const id = useId().replaceAll(':', '');
  const paint = (k) => 'url(#' + id + k + ')';
  const metal = paint('m'),
    dark = paint('d'),
    glass = paint('g');
  const lens = (
    <g>
      <circle r="16" fill="#15171e" stroke="#575460" strokeWidth="2" />
      <circle r="12" fill={glass} />
      <circle r="6" fill="#0b0c14" />
      <circle cx="-4" cy="-6" r="2" fill="white" opacity=".85" />
    </g>
  );
  const w = kind === 'tablet' ? 83 : 51;
  return (
    <svg
      viewBox="0 0 160 120"
      style={{ width: '90%', height: '94%', filter: 'drop-shadow(0 5px 4px var(--z-depth))' }}
      fill="none"
    >
      <defs>
        <linearGradient id={id + 'm'} x2="1" y2=".35">
          <stop stopColor="#b0aca8" />
          <stop offset=".18" stopColor="#fffefa" />
          <stop offset=".55" stopColor="#eeeae6" />
          <stop offset="1" stopColor="#a09d9c" />
        </linearGradient>
        <linearGradient id={id + 'd'} x2=".9" y2=".65">
          <stop stopColor="#626166" />
          <stop offset=".46" stopColor="#2e2d31" />
          <stop offset="1" stopColor="#151518" />
        </linearGradient>
        <radialGradient id={id + 'g'} cx=".28" cy=".14" r="1">
          <stop stopColor="#e1ae89" />
          <stop offset=".45" stopColor="#7d6078" />
          <stop offset=".8" stopColor="#343442" />
          <stop offset="1" stopColor="#14151c" />
        </radialGradient>
      </defs>
      {kind === 'recorder' && (
        <>
          <path fill={dark} d="M14 47 41 25h103l4 5v42l-25 22H14z" />
          <path fill="#69686b" d="m14 47 27-22h102l-21 22z" />
          <rect x="11" y="46" width="114" height="48" rx="4" fill={dark} stroke="#777478" />
          {[0, 1, 2, 3].map((i) => (
            <g key={i} transform={'translate(' + (18 + (i % 2) * 40) + ' ' + (53 + Math.floor(i / 2) * 18) + ')'}>
              <rect width="37" height="15" rx="2" fill="#101115" />
              <rect x="2" y="2" width="29" height="10" rx="1" fill="#464549" />
              <circle cx="33" cy="7" r="1" fill="#e7ab69" />
            </g>
          ))}
          <circle cx="108" cy="65" r="6" stroke="#aaa7a3" />
          <rect x="102" y="78" width="12" height="4" fill="#070708" />
        </>
      )}
      {kind === 'router' && (
        <>
          {[38, 80, 122].map((x) => (
            <rect key={x} x={x - 3} y="12" width="6" height="61" rx="3" fill={dark} />
          ))}
          <path d="M16 76 33 54h94l17 22v13q0 7-7 7H23q-7 0-7-7Z" fill={metal} />
          <rect x="16" y="74" width="128" height="21" rx="7" fill={dark} />
          {[0, 1, 2, 3, 4].map((n) => (
            <circle key={n} cx={45 + n * 10} cy="84" r="1.7" fill="#eda561" />
          ))}
        </>
      )}
      {kind === 'intercom' && (
        <>
          <rect x="50" y="6" width="60" height="108" rx="8" fill={metal} stroke="#9b9999" />
          <rect x="55" y="10" width="50" height="65" rx="6" fill={dark} />
          <g transform="translate(80 33) scale(.9)">{lens}</g>
          {[0, 1, 2].map((n) => (
            <rect key={n} x="68" y={55 + n * 4} width="24" height="1.6" rx=".8" fill="#090a0b" />
          ))}
          <circle cx="80" cy="93" r="12" fill={dark} stroke="#c79c7f" strokeWidth="2" />
          <circle cx="80" cy="93" r="9" fill={metal} />
        </>
      )}
      {(kind === 'ptz' || kind === 'dome') && (
        <>
          <circle cx="80" cy="65" r="41" fill={dark} />
          <g transform="translate(75 78) scale(1.25)">{lens}</g>
          {kind === 'ptz' ? (
            <path d="M36 64Q37 30 68 23V10h24v13q32 9 32 41l-8 13Q80 44 44 77Z" fill={metal} />
          ) : (
            <rect x="23" y="26" width="114" height="36" rx="12" fill={metal} />
          )}
        </>
      )}
      {kind === 'turret' && (
        <>
          <rect x="21" y="20" width="118" height="32" rx="11" fill={metal} />
          <path d="M28 43H132Q127 101 80 99Q33 99 28 43Z" fill={metal} />
          <circle cx="72" cy="72" r="35" fill={dark} />
          <g transform="translate(67 73) scale(1.12)">{lens}</g>
          <circle cx="96" cy="73" r="4" fill="#e0b786" />
        </>
      )}
      {kind === 'fisheye' && (
        <>
          <circle cx="80" cy="60" r="52" fill={metal} />
          <circle cx="80" cy="60" r="39" fill={dark} />
          <circle cx="80" cy="60" r="31" fill={glass} />
          <ellipse cx="72" cy="47" rx="16" ry="9" fill="#fff" opacity=".3" />
          <circle cx="80" cy="105" r="2" fill="#c78556" />
        </>
      )}
      {kind === 'bullet' && (
        <>
          <path d="M122 52v42h19" stroke="#b5b4b4" strokeWidth="14" />
          <rect x="132" y="68" width="11" height="42" rx="4" fill={metal} />
          <g transform="rotate(-15 80 60)">
            <rect x="37" y="30" width="98" height="55" rx="14" fill={metal} />
            <ellipse cx="39" cy="58" rx="23" ry="28" fill={dark} stroke="#eee" strokeWidth="3" />
            <g transform="translate(39 58)">{lens}</g>
          </g>
        </>
      )}
      {(kind === 'mobile' || kind === 'tablet') && (
        <g transform={'translate(' + (80 - w / 2) + ' 7)'}>
          <rect width={w} height="106" rx="10" fill={dark} stroke="#a59e99" strokeWidth="2" />
          <rect x="3" y="3" width={w - 6} height="100" rx="8" fill={glass} />
          <rect x={w / 2 - 8} y="6" width="16" height="4" rx="2" fill="#161619" />
          <rect x={w / 2 - 10} y="97" width="20" height="2" rx="1" fill="#f9f5ef" />
        </g>
      )}
      {kind === 'tv' && (
        <>
          <path d="m42 83-11 17m87-17 11 17" stroke="#696461" strokeWidth="5" />
          <rect x="10" y="17" width="140" height="77" rx="4" fill={glass} stroke="#29272a" strokeWidth="4" />
          <path d="m12 88 44-30 23 13 35-28 34 24v25H12Z" fill="#171620" opacity=".58" />
        </>
      )}
      {kind === 'printer' && (
        <>
          <rect x="42" y="10" width="76" height="65" rx="3" fill="#f6f3f0" stroke="#bab6b1" />
          <rect x="20" y="37" width="120" height="57" rx="9" fill={metal} />
          <rect x="20" y="49" width="120" height="42" rx="7" fill={dark} />
          <circle cx="127" cy="59" r="2" fill="#e69851" />
          <path d="M45 69h70l7 38H38Z" fill={metal} />
          <path d="M55 81h49M54 89h37" stroke="#97908c" strokeWidth="2" />
        </>
      )}
    </svg>
  );
}
