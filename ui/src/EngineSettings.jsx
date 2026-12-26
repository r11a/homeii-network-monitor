import { useState } from 'react';
import { Bell, DatabaseBackup, Home, ListChecks, Monitor, Radar, Server, Users } from 'lucide-react';
import { Hardware, Switcher } from './NetworkViews';
import InventoryTools from './InventoryTools';
import TransferPanel from './TransferPanel';
import EngineOperations from './EngineOperations';
import { IncidentRules } from './IncidentDesk';

export default function EngineSettings({
  l,
  config,
  connected,
  groups, categories, time,
  discovery,
  language,
  setLanguage,
  theme,
  setTheme,
  layout,
  setLayout,
  notifications,
  setNotifications,
  appearance,
  restored,
  setBusy,
  explain,
  busy,
  act,
  post,
  add,
  setError,
  user,
  stale,
}) {
  // Setup can open before the configuration request returns. Resolve its default after loading.
  const [panel, setPanel] = useState(null);
  const [network, setNetwork] = useState('192.168.1.0/24');
  const [connection, setConnection] = useState({ url: '', username: '', password: '' });
  const [haToken, setHaToken] = useState('');
  const [identities, setIdentities] = useState(false);
  const items = [
    ...(config?.configured ? [[Radar, 'discovery', l('גילוי התקנים', 'Discovery')]] : []),
    ...(config?.configured ? [[ListChecks, 'inventory', l('קטגוריות וסל מחזור','Categories and bin')]] : []),
    [Monitor, 'appearance', l('תצוגה ושפה', 'Appearance')],
    [Bell, 'notifications', l('התראות', 'Notifications')],
    [Server, 'engine', l('מנוע הניטור', 'Monitoring engine')],
    ...(config?.configured ? [[Home, 'ha', 'Home Assistant']] : []),
    [Users, 'users', l('משתמשים', 'Users')],
    [ListChecks, 'audit', l('יומן פעולות', 'Audit log')],
    [DatabaseBackup, 'backup', l('גיבוי והעברה', 'Backup')],
  ];
  const active = items.some((i) => i[1] === panel) ? panel : config?.configured ? 'discovery' : 'engine';
  return (
    <div className="z-stack">
      <div className="z-between">
        <h1>{l('הגדרות מערכת', 'System settings')}</h1>
        <small dir="ltr">
          HOMEii {config?.version_label} {config?.version && '· Zabbix ' + config.version}
        </small>
      </div>
      <div className="z-settings">
        <div className="z-settings-menu">
          {items.map(([Icon, id, name]) => (
            <button
              key={id}
              disabled={busy}
              aria-pressed={id === active}
              onClick={() => {
                setPanel(id);
                setHaToken('');
              }}
            >
              <Icon size={18} />
              {name}
            </button>
          ))}
        </div>
        <div className="z-stack">
          {active==='inventory' && <InventoryTools {...{l,groups,categories,busy,act,post,time}}/>}
          {active === 'appearance' && (
            <section className="z-section z-stack">
              <h2>{l('תצוגה ושפה', 'Appearance')}</h2>
              <div className="z-palettes">
                {['dark', 'light'].map((t) => (
                  <button
                    key={t}
                    className={'z-palette z-' + t}
                    onClick={() => setTheme(t)}
                    aria-pressed={theme === t}
                  >
                    <Hardware name="wifi" />
                    <strong>{t === 'dark' ? l('גרפיט', 'Graphite') : l('שנהב', 'Ivory')}</strong>
                  </button>
                ))}
              </div>
              <div className="z-setting">
                <strong>{l('שפה', 'Language')}</strong>
                <Switcher
                  label={l('שפה', 'Language')}
                  value={language}
                  onChange={setLanguage}
                  items={[
                    ['he', 'עברית'],
                    ['en', 'English'],
                  ]}
                />
              </div>
              <div className="z-setting">
                <strong>{l('תצוגת התקנים', 'Device layout')}</strong>
                <Switcher
                  label={l('תצוגת התקנים', 'Device layout')}
                  value={layout}
                  onChange={setLayout}
                  items={[
                    ['tiles', l('אריחים', 'Tiles')],
                    ['list', l('רשימה', 'List')],
                  ]}
                />
              </div>
            </section>
          )}
          {active === 'engine' && (
            <>
              <section className="z-section">
                <Hardware name="server" />
                <h2>{l('מנוע הניטור', 'Monitoring engine')}</h2>
                {config?.configured && (
                  <span className={'z-state ' + (connected ? 'z-online' : 'z-unknown')}>
                    <bdi>Zabbix {config.version}</bdi> ·{' '}
                    {config.local_engine ? l('מובנה', 'Built in') : l('שרת חיצוני', 'External server')} ·{' '}
                    {connected ? l('מחובר', 'Connected') : l('ממתין לחיבור', 'Waiting for connection')}
                  </span>
                )}
                <p>
                  {stale
                    ? l('לא ניתן לאמת את מצב החיבור למנוע.', 'Connection status unavailable.')
                    : config?.local_engine
                      ? l(
                          'המנוע פועל בתוך התוסף. אין צורך בשם משתמש או בסיסמה.',
                          'The engine runs inside this app. No credentials are needed.'
                        )
                      : config?.configured
                        ? l(
                            'החיבור מוגדר. אפשר להוסיף התקנים ידנית או להפעיל גילוי.',
                            'Connection configured. Add devices manually or enable discovery.'
                          )
                        : l(
                            'התוסף המקומי מתחבר אוטומטית; חיבור לשרת אחר הוא אפשרות מתקדמת.',
                            'The local add-on connects automatically; connecting another server is an advanced option.'
                          )}
                </p>
                {connected && (
                  <button className="z-primary" disabled={busy} onClick={() => add()}>
                    {l('הוסף התקן', 'Add device')}
                  </button>
                )}
                <details>
                  <summary>{l('חיבור לשרת קיים', 'Connect an existing server')}</summary>
                  {config?.configured && (
                    <p>
                      {l(
                        'חיבור לשרת Zabbix אחר יחליף את מקור הניטור ואת רשימת ההתקנים המוצגת.',
                        'Connecting another Zabbix server replaces the current monitoring source and displayed inventory.'
                      )}
                    </p>
                  )}
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      if (
                        await act(
                          () => post('/engine/connect', connection),
                          l('המנוע חובר בהצלחה', 'Engine connected')
                        )
                      )
                        setConnection({ url: '', username: '', password: '' });
                    }}
                  >
                    <label>
                      {l('כתובת השרת', 'Server URL')}
                      <input
                        required
                        type="url"
                        value={connection.url}
                        onChange={(e) => setConnection({ ...connection, url: e.target.value })}
                        placeholder="https://zabbix.example.org/zabbix"
                        dir="ltr"
                      />
                    </label>
                    <label>
                      {l('שם משתמש', 'Username')}
                      <input
                        required
                        autoComplete="off"
                        value={connection.username}
                        onChange={(e) => setConnection({ ...connection, username: e.target.value })}
                      />
                    </label>
                    <label>
                      {l('סיסמה', 'Password')}
                      <input
                        required
                        type="password"
                        autoComplete="new-password"
                        value={connection.password}
                        onChange={(e) => setConnection({ ...connection, password: e.target.value })}
                      />
                    </label>
                    <button className="z-primary" disabled={busy}>
                      {l('בדיקה וחיבור', 'Test and connect')}
                    </button>
                  </form>
                </details>
              </section>
            </>
          )}
          {active === 'discovery' && (
            <>
              <section className="z-section">
                <div className="z-intro">
                  <Hardware name="wifi" />
                  <div className="z-copy">
                    <h2>{l('גילוי התקנים', 'Device discovery')}</h2>
                    <p>
                      {l(
                        'בחר אילו התקנים להוסיף לניטור לאחר הגילוי.',
                        'Choose which devices to monitor after discovery.'
                      )}
                    </p>
                  </div>
                </div>
                <form
                  className="z-inline"
                  onSubmit={(e) => {
                    e.preventDefault();
                    act(
                      () => post('/engine/discovery', { network }),
                      l(
                        'הגילוי הוגדר. התוצאות יופיעו לאחר סריקת המנוע.',
                        'Discovery configured. Results appear after the engine scans the network.'
                      )
                    );
                  }}
                >
                  <label>
                    {l('טווח רשת', 'Network range')}
                    <input required value={network} onChange={(e) => setNetwork(e.target.value)} dir="ltr" />
                  </label>
                  <button className="z-primary" disabled={busy}>
                    <Radar size={17} />
                    {l('הפעל גילוי', 'Enable discovery')}
                  </button>
                </form>
                {!!discovery?.networks?.length && (
                  <p>
                    {l('גילוי פעיל', 'Active discovery')} · <bdi dir="ltr">{discovery.networks.join(' · ')}</bdi>
                  </p>
                )}
                <button disabled={busy} onClick={() => add('discovery')}>
                  <ListChecks size={17} />
                  {l('הצג תוצאות גילוי', 'Show discovered devices')}
                  {discovery?.pending > 0 && <strong> · {discovery.pending}</strong>}
                </button>
              </section>
            </>
          )}
          {active === 'ha' && (
            <>
              <section className="z-section">
                <Hardware name="smart" />
                <h2>Home Assistant</h2>
                <p>
                  {l(
                    'הדביקו את המפתח באינטגרציית HOMEii. לקבלת סיכום והתראות 5GHz מספיק מפתח קריאה.',
                    'Paste the key into the HOMEii integration. A read-only key supports 5 GHz reports and alerts.'
                  )}
                </p>
                {config?.ha_paired && !haToken && <small>{l('כבר הונפק מפתח חיבור', 'A connection key was already issued')}</small>}
                {!identities && !haToken && (
                  <button className="z-primary" disabled={busy} onClick={() => act(async () => {
                    const key = await post('/engine/guard/keys', {kind:'ha_read', label:'Home Assistant · Read only'});
                    setHaToken(key.token);
                  })}>
                    {l('יצירת מפתח קריאה נפרד', 'Create a separate read-only key')}
                  </button>
                )}
                <label className="z-checkbox">
                  <input
                    type="checkbox"
                    checked={identities}
                    disabled={busy}
                    onChange={(e) => {
                      setIdentities(e.target.checked);
                      setHaToken('');
                    }}
                  />
                  {l('לאפשר למפתח החדש גם סנכרון זיהוי', 'Allow device identification with the new key')}
                </label>
                {identities && (
                  <small>
                    {l(
                      'אינטגרציה מעודכנת תשלח שמות, יצרנים ודגמים רק להתאמות ברשת המקומית. שמות ידניים יישמרו.',
                      'The updated integration sends names, manufacturers and models for local matches only. Manual names are preserved.'
                    )}
                  </small>
                )}
                <button
                  disabled={busy}
                  onClick={() =>
                    act(async () => {
                      if (
                        window.confirm(
                          l('יצירת מפתח תבטל את המפתח הקיים. להמשיך?', 'This revokes the current key. Continue?')
                        )
                      )
                        setHaToken((await post('/engine/ha-token' + (identities ? '?identities=true' : ''))).token);
                    })
                  }
                >
                  {l('יצירה או החלפה של המפתח הראשי', 'Create or replace the primary key')}
                </button>
                {haToken && (
                  <label>
                    {haToken.startsWith('hm.') ? l(
                      'מפתח קריאה נפרד · ביטול דרך אבטחה ← חיבור מקורות',
                      'Separate read-only key · revoke under Security → Connections'
                    ) : l(
                      'מפתח חיבור — יצירת מפתח חדש מבטלת את הקודם',
                      'Connection key — generating another revokes the previous key'
                    )}
                    <input readOnly value={haToken} onFocus={(e) => e.target.select()} dir="ltr" />
                  </label>
                )}
              </section>
            </>
          )}
          {active === 'notifications' && (
            <>
              <IncidentRules groups={groups} {...{ l, post, act, busy }} />
              <section className="z-section">
                <Hardware name="desktop" />
                <h2>{l('התראות בדפדפן', 'Browser notifications')}</h2>
                <p>
                  {l(
                    'התראות על אירועים חדשים כשהממשק פתוח. ישויות Home Assistant מאפשרות להגדיר התראות גם כשהדפדפן סגור.',
                    'New incident alerts while this interface is open. Home Assistant entities support automations when the browser is closed.'
                  )}
                </p>
                <button
                  onClick={async () => {
                    if (notifications) {
                      setNotifications(false);
                      localStorage.setItem('homeii-notifications', '0');
                      return;
                    }
                    if (typeof Notification === 'undefined') {
                      setError('notifications_unavailable');
                      return;
                    }
                    const permission = await Notification.requestPermission();
                    const enabled = permission === 'granted';
                    if (!enabled) setError('notifications_unavailable');
                    setNotifications(enabled);
                    localStorage.setItem('homeii-notifications', enabled ? '1' : '0');
                  }}
                >
                  {notifications
                    ? l('כבה התראות', 'Disable notifications')
                    : l('הפעל התראות', 'Enable notifications')}
                </button>
              </section>
            </>
          )}
          {active === 'backup' && (
            <TransferPanel {...{l, language, post, busy, setBusy, add, explain, appearance, restored, connected}} />
          )}
          {['users', 'audit'].includes(active) && <EngineOperations tab={active} {...{ language, user, l }} />}
        </div>
      </div>
    </div>
  );
}
