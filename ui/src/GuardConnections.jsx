import { useState } from 'react';
import { Copy, KeyRound } from 'lucide-react';

const help = {
  ha_read: [
    'Home Assistant · Read only',
    'קריאת מצב האתר, תקלות והמלצות 5GHz באינטגרציה. ללא סנכרון זהויות או כתיבה.',
    'Read site status, incidents and 5 GHz advice in the integration. No identity sync or writes.',
  ],
  equipment: [
    'Camera inventory · מלאי ציוד',
    'לעדכון אוטומטי ממערכת חיצונית, ייבאו תחילה את הציוד במסך הזיהוי. מפתח זה מאפשר עדכון מלאי קיים לפי MAC בלבד.',
    'Import equipment first. This key accepts metadata updates only for MAC addresses already in the inventory.',
  ],
  analytics_services: [
    'HOMEii Analytics · Services',
    'קריאה בלבד לכל האתר. כולל חיבורי ציוד, תקלות, מדדי שירות וחותמות זמן. ללא סיסמאות, הערות או מספרים סידוריים.',
    'Site-wide read-only inventory, dependencies, alerts, service readings and timestamps. Excludes credentials, notes and serial numbers.',
  ],
  analytics: [
    'HOMEii Analytics',
    'ב־Analytics פתחו את חיבור ניטור הרשת. הזינו את הכתובת הפנימית של המוניטור, בחרו אסימון קריאה בלבד והדביקו את המפתח פעם אחת. הגישה כוללת את כל מלאי האתר ותקלות הרשת.',
    'In Analytics, open Network Monitor settings, enter the internal monitor URL, choose read-only token and paste this key once. Grants site-wide inventory and network incident access.',
  ],
  ha: [
    'Home Assistant',
    'ישויות מספריות ובינאריות בלבד. הדביקו את המפתח והמיפוי בהגדרה מחדש של אינטגרציית HOMEii.',
    'Paste the key and selected numeric or binary sensor mappings when reconfiguring the HOMEii integration.',
  ],
  vms: [
    'VMS · ONVIF',
    'השתמשו במדדי מערכת ההקלטה או בחיישני ONVIF שכבר מחוברים ל־Home Assistant. המערכת מקבלת חיוויים בלבד.',
    'Use recorder metrics or existing Home Assistant ONVIF sensors. Only measurements are collected.',
  ],
  switch: [
    'Switch · PoE',
    'בכרטיס ההתקן פתחו שירותים ומדדים להפעלת ניטור SNMP מקומי של Aruba ו־Alta Labs. המפתח מיועד ליצוא מהבקר.',
    'Open Services and metrics on the device card for local Aruba and Alta Labs SNMP monitoring. This key is for controller exports.',
  ],
  firewall: [
    'Firewall',
    'בחרו אירועים שמערכת חומת האש כבר מסווגת. קשרו קוד אירוע לשדה המתאים.',
    'Map event codes already classified by your firewall to the appropriate fields.',
  ],
  ids: [
    'Suricata · EVE',
    'חברו יומן EVE בפורמט JSON ממערכת קיימת. מועברים מונים בלבד.',
    'Read an existing EVE JSON log. Only counts are sent.',
  ],
  zeek: [
    'Zeek · conn.log',
    'חברו יומן JSON. המדד הוא נפח יוצא בחיבורים שדווחו בחלון, מחולק בזמן החלון.',
    'Read JSON connection records. The rate represents reported outbound bytes divided by the interval.',
  ],
  syslog: [
    'Syslog',
    'בחרו יצוא JSON ממאסף היומנים הקיים ומפו קודי אירוע לשדות.',
    'Use normalized JSON from your existing log collector and map its event codes.',
  ],
  inventory: [
    'Policy · KEV',
    'שלבו הערכות מדיניות, תמיכה ועדכונים שאומתו מול היצרן. התאמה ל־KEV דורשת רשימת ממצאים מאושרים.',
    'Use verified support, policy and update assessments. KEV matching requires confirmed advisories.',
  ],
  site: [
    'Site · Hub',
    'צרו כאן מפתח נפרד לכל סניף. באתר המרוחק צרו מפתח יצוא. המגשר מעביר סיכום בלבד.',
    'Create a separate key here for each branch and an export key at the remote site. The relay sends totals only.',
  ],
  export: [
    'Site · Export',
    'מפתח קריאה לסיכום האתר המקומי בלבד. הגדירו אותו במגשר לצד המפתח מהמרכז.',
    'Read-only local site totals. Pair with the hub key on the relay.',
  ],
};

function CopyBox({ text, l }) {
  const [done, set] = useState(false);
  return (
    <div className="g-copy">
      <textarea
        readOnly
        dir="ltr"
        value={text}
        onFocus={(e) => e.target.select()}
        rows={Math.min(10, text.split('\n').length + 1)}
        aria-label={l('פרטים להעתקה', 'Copy details')}
      />
      <button
        type="button"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            set(true);
            setTimeout(() => set(false), 2000);
          } catch {
            set(false);
          }
        }}
      >
        <Copy size={15} />
        {done ? l('הועתק', 'Copied') : l('העתקה', 'Copy')}
      </button>
    </div>
  );
}

export default function Connections({ data, l, act, post, busy, time }) {
  const [kind, set] = useState('ha');
  const [key, save] = useState('');
  const [ip, select] = useState(data.devices[0]?.ip || '');
  const [metric, pick] = useState('');
  const [entity, edit] = useState('');
  const [lines, update] = useState([]);
  const [label, name] = useState('');
  const fields = data.sources[kind] || [];
  const field = fields.includes(metric) ? metric : fields[0];
  const spec = data.fields[field];
  const site = kind === 'site';
  const relay = !['ha', 'ha_read', 'export', 'analytics','analytics_services'].includes(kind);
  const sample =
    kind === 'ha'
      ? [...lines, ...(entity ? [ip + ' ' + field + ' ' + entity.trim()] : [])].join('\n')
      : JSON.stringify(
          {
            rows: [
              {
                ip,
                stamp: Math.floor(Date.now() / 1000),
                values: { [field]: spec?.unit === 'bool' ? 1 : (spec?.limit ?? 1) },
              },
            ],
          },
          null,
          2
        );
  const generate = (e) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const body = { kind, label: label.trim() };
    if (site)
      Object.assign(body, {
        customer: form.get('customer'),
        readers: form
          .get('readers')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        target: Number(form.get('target')),
      });
    act(async () => {
      const result = await post('/engine/guard/keys', body);
      save(result.token);
      name('');
    });
  };
  return (
    <>
      {data.pairings?.length>0 && <section className="z-section z-stack">
        <h2>HOMEII Analytics</h2>
        <p>{l('אשרו רק קוד זהה לזה שבמסך Analytics שפתחתם. החיבור מאפשר קריאה של כל המלאי, התקלות ומדדי השירות באתר.',
          'Only approve a code matching your own Analytics window. Grants read-only site inventory, incidents and service metrics.')}</p>
        {data.pairings.map(pair=><div className="z-between" key={pair.id}>
          <div><strong dir="ltr">{pair.id.match(/.{4}/g).join(' ')}</strong><small>{l('בתוקף עד ','Expires ')}{time(pair.expires)}</small></div>
          {pair.approved?<small>{l('אושר. השלימו ב־Analytics','Approved. Finish in Analytics')}</small>:
            <button className="z-primary" disabled={busy} onClick={()=>act(()=>post('/engine/guard/pair/'+pair.id,{approve:true}))}>
              {l('הקוד תואם · אישור','Codes match · Approve')}</button>}
          <button disabled={busy} onClick={()=>act(()=>post('/engine/guard/pair/'+pair.id,{approve:false}))}>{l('ביטול','Cancel')}</button>
        </div>)}
      </section>}
      <section className="z-section z-stack">
        <h2>{l('חיבור מקור נתונים', 'Connect a data source')}</h2>
        <p>
          {l(
            'התחילו בחיבור אחד. המערכת תציג מדידה רק אחרי קבלת דיווח מהציוד.',
            'Start with one source. Values appear after the first report.'
          )}
        </p>
        <label>
          {l('מקור', 'Source')}
          <select
            value={kind}
            onChange={(e) => {
              set(e.target.value);
              save('');
              name('');
              pick('');
              edit('');
            }}
          >
            {Object.keys(data.sources).map((k) => (
              <option value={k} key={k}>
                {help[k]?.[0] || k}
              </option>
            ))}
          </select>
        </label>
        {help[kind] && <p>{l(...help[kind].slice(1))}</p>}
        {kind.startsWith('analytics') && <p>{l('לצימוד מהיר התחילו ב־Analytics ← ניטור רשת ← חיבור. בקשות יופיעו כאן לאישור.','For quick pairing, start in Analytics → Network monitoring → Connection. Requests appear here.')}</p>}
        {kind.startsWith('analytics') && <code dir="ltr">GET /api/ha/dashboard · Authorization: Bearer …</code>}
        {kind === 'equipment' && (
          <details>
            <summary>{l('דוגמה לעדכון', 'Example update')}</summary>
            <code dir="ltr">POST /api/guard/receive · Authorization: Bearer …</code>
            <CopyBox
              text={JSON.stringify({ source: 'onvif', rows: [{ mac: '02:00:00:00:00:11', firmware: '1.3' }] })}
              l={l}
            />
          </details>
        )}
        {fields.length > 0 && (
          <details open={kind === 'ha'}>
            <summary>{l('בחירת התקן ומדד', 'Choose a device and measurement')}</summary>
            <div className="z-stack">
              <div className="z-pair">
                <label>
                  {l('התקן', 'Device')}
                  <select value={ip} onChange={(e) => select(e.target.value)}>
                    {data.devices.map((d) => (
                      <option key={d.id} value={d.ip}>
                        {d.name} · {d.ip}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  {l('מדד לדוגמה', 'Example field')}
                  <select value={field} onChange={(e) => pick(e.target.value)}>
                    {fields.map((k) => (
                      <option key={k} value={k}>
                        {l(...data.fields[k].label)} · {k}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              {spec && (
                <small>
                  <bdi>
                    {field} · {spec.unit}
                  </bdi>{' '}
                  · {l(...spec.help)} {spec.unit === 'bool' && l('פעיל הוא 1 וכבוי הוא 0.', 'On is 1 and off is 0.')}
                </small>
              )}
              {kind === 'ha' ? (
                <>
                  <label>
                    {l('מזהה ישות מתוך Home Assistant', 'Home Assistant entity ID')}
                    <input
                      dir="ltr"
                      placeholder="sensor.panel_battery"
                      value={entity}
                      onChange={(e) => edit(e.target.value)}
                    />
                  </label>
                  <div className="z-toolbar">
                    <button
                      disabled={!ip || !/^(binary_sensor|sensor)\.[a-z0-9_]+$/.test(entity.trim())}
                      onClick={() => {
                        update([
                          ...lines.filter((s) => !s.startsWith(ip + ' ' + field + ' ')),
                          ip + ' ' + field + ' ' + entity.trim(),
                        ]);
                        edit('');
                      }}
                    >
                      {l('הוספת שורה', 'Add mapping')}
                    </button>
                    {!!lines.length && (
                      <button onClick={() => update(lines.slice(0, -1))}>
                        {l('הסרת שורה אחרונה', 'Undo last line')}
                      </button>
                    )}
                  </div>
                </>
              ) : (
                <small>
                  {l(
                    'מבנה דיווח לדוגמה. יש להעביר נתונים אמיתיים בלבד.',
                    'Sample report format. Send real measurements only.'
                  )}
                </small>
              )}
              {sample && <CopyBox text={sample} l={l} />}
            </div>
          </details>
        )}
        {!key ? (
          <form onSubmit={generate} className="z-stack">
            <label>
              {site ? l('שם האתר', 'Site name') : l('שם לחיבור', 'Connection name')}
              <input
                required
                value={label}
                onChange={(e) => name(e.target.value)}
                maxLength={80}
                placeholder={
                  site ? l('סניף מרכז', 'Central branch') : l('לדוגמה, בקר ראשי', 'For example, main controller')
                }
              />
            </label>
            {site && (
              <>
                <div className="z-pair">
                  <label>
                    {l('לקוח', 'Customer')}
                    <input name="customer" maxLength={80} />
                  </label>
                  <label>
                    {l('יעד זמינות באחוזים', 'Availability target %')}
                    <input name="target" type="number" min="0.01" max="100" step="0.01" defaultValue="99.9" />
                  </label>
                </div>
                <label>
                  {l('שמות משתמשים מורשים, מופרדים בפסיק', 'Allowed usernames separated by commas')}
                  <input name="readers" placeholder={l('ריק למנהלים בלבד', 'Empty for administrators only')} />
                </label>
              </>
            )}
            <button className="z-primary" disabled={busy || !label.trim()}>
              <KeyRound size={16} />
              {l('יצירת מפתח ייעודי', 'Create scoped key')}
            </button>
          </form>
        ) : (
          <div className="z-stack" role="status">
            <strong>{l('המפתח יוצג פעם אחת. שמרו אותו במקום מאובטח.', 'Shown once. Store the key securely.')}</strong>
            <CopyBox text={key} l={l} />
            <button onClick={() => save('')}>{l('סיום והסתרה', 'Done and hide')}</button>
          </div>
        )}
        {relay && (
          <small>
            {l(
              'העבירו את המפתח למגשר חיצוני לפי המדריך. אין להזין אותו בכתובת הדפדפן.',
              'Use the external relay as described in the guide. Keep keys out of URLs.'
            )}
          </small>
        )}
        <a
          target="_blank"
          rel="noreferrer"
          href="https://github.com/r11a/homeii-network-monitor/blob/feature/zabbix-local-8/docs/SECURITY-CENTER.md"
        >
          {l('מדריך מתקין ודוגמאות חיבור', 'Installation guide and examples')}
        </a>
      </section>
      <section className="z-section z-stack">
        <h2>{l('חיבורים באתר', 'Site connections')}</h2>
        {!data.keys?.length && <small>{l('עדיין אין מקורות חיצוניים.', 'No external connections yet.')}</small>}
        {data.keys?.map((k) => (
          <div key={k.id} className="z-between">
            <div className="z-copy">
              <strong>
                {k.label} · {help[k.kind]?.[0]}
              </strong>
              <small>{k.updated ? time(k.updated) : l('ממתין לדיווח ראשון', 'Waiting for first report')}</small>
            </div>
            <button
              disabled={busy}
              onClick={() => {
                if (window.confirm(l('לבטל את הגישה לחיבור הזה?', 'Revoke this connection?')))
                  act(async () => {
                    await post('/engine/guard/keys/' + k.id + '/revoke');
                    save('');
                  });
              }}
            >
              {l('ביטול גישה', 'Revoke')}
            </button>
          </div>
        ))}
      </section>
      <details className="z-section">
        <summary>{l('התראה כשהניטור עצמו נעצר', 'Alert when monitoring itself stops')}</summary>
        <p>
          {l(
            'הפעילו את המגשר במצב watch במחשב נפרד. הוא בודק את זמינות המנוע ושולח התראת נפילה וחזרה ליעד שהוגדר.',
            'Run the relay in watch mode on a separate computer. It checks readiness and sends outage and recovery notifications to your webhook.'
          )}
        </p>
      </details>
    </>
  );
}
