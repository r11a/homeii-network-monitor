import { useEffect, useState } from 'react';
import { Archive, Download, FolderOpen, RotateCcw, Upload } from 'lucide-react';
import { Pager, Switcher } from './NetworkViews';
import { download, exportInventory } from './inventoryFiles';

const send = (post, action, data) => post('/engine/transfer/' + action, data);
const saveJson = (data, scope) =>
  download('homeii-' + scope + '-' + new Date().toISOString().slice(0, 10) + '.json', JSON.stringify(data));

export default function TransferPanel({
  l,
  language,
  post,
  busy,
  setBusy,
  add,
  explain,
  appearance,
  restored,
  connected,
}) {
  const [scope, setScope] = useState('all');
  const [status, setStatus] = useState(null);
  const [plan, setPlan] = useState(null);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [page, go] = useState(1);
  const [fileId, pick] = useState('');
  const selected = status?.files?.find((f) => f.id === fileId) || status?.files?.[0];
  const names = {
    manual: l('ידני', 'Manual'),
    daily: l('יומי', 'Daily'),
    before: l('לפני שחזור', 'Before restore'),
    add: l('חדש', 'New'),
    update: l('עדכון', 'Update'),
    external: l('חיצוני', 'External'),
    conflict: l('סתירה', 'Conflict'),
    same: l('זהה', 'Unchanged'),
    skip: l('קיים', 'Existing'),
    appearance: l('תצוגה', 'Appearance'),
    rules: l('כללי התראה', 'Incident rules'),
  };
  const sections = [
    ['all', l('גיבוי ושחזור', 'Backups')],
    ['devices', l('התקנים', 'Devices')],
    ['settings', l('הגדרות', 'Settings')],
  ];
  useEffect(() => {
    let current = true;
    send(post, 'status', {})
      .then((data) => {
        if (current) setStatus(data);
      })
      .catch((e) => {
        if (current) setError(e.message);
      });
    return () => {
      current = false;
    };
  }, [post]);

  function clear() {
    setError('');
    setNotice('');
    setPlan(null);
    setResult(null);
    go(1);
  }
  async function run(task) {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    setResult(null);
    try {
      await task();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  async function preview(data, update = false) {
    setPlan(null);
    const payload = { package: data, update, appearance };
    const details = await send(post, 'preview', payload);
    go(1);
    setPlan({ payload, ...details });
  }
  async function readFile(file) {
    if (!file) return;
    setPlan(null);
    if (file.size > 16 * 1024 * 1024) throw new Error('invalid_backup');
    let data;
    try {
      data = JSON.parse((await file.text()).replace(/^\uFEFF/, ''));
    } catch {
      throw new Error('invalid_backup');
    }
    if (!data || typeof data !== 'object') throw new Error('invalid_backup');
    if (scope === 'devices' && !Array.isArray(data.devices)) throw new Error('invalid_backup');
    if (scope === 'settings' && !data.settings) throw new Error('invalid_backup');
    if (scope === 'devices') delete data.settings;
    if (scope === 'settings') delete data.devices;
    await preview(data);
  }
  async function apply() {
    const done = await send(post, 'restore', { ...plan.payload, token: plan.token });
    setPlan(null);
    setResult(done);
    pick(done.backup);
    restored(done.appearance);
    setStatus(await send(post, 'status', {}));
  }
  async function changePolicy(daily) {
    setStatus(await send(post, 'schedule', { daily }));
    setNotice(l('תזמון הגיבוי נשמר', 'Schedule saved'));
  }
  const changes = plan && (plan.counts.add || 0) + (plan.counts.update || 0);
  const settings = plan && Object.keys(plan.settings);
  const date = (stamp) => new Date(stamp * 1000).toLocaleString(language === 'he' ? 'he-IL' : 'en-GB');
  return (
    <section className="z-section z-stack z-transfer" aria-busy={busy}>
      <Switcher
        label={l('העברת נתונים', 'Data transfer')}
        items={sections}
        value={scope}
        onChange={(value) => {
          if (!busy && !plan) {
            clear();
            setScope(value);
          }
        }}
      />
      {plan ? (
        <>
          <div className="z-between">
            <h2>{l('בדיקה לפני שחזור', 'Review restore')}</h2>
            <button disabled={busy} onClick={clear}>
              {l('ביטול', 'Cancel')}
            </button>
          </div>
          {plan.legacy && (
            <small>
              {l(
                'גרסה 7 · יועברו רק הגדרות תצוגה וגיבוי תואמות. טווחי רשת וסריקות לא יופעלו.',
                'Version 7 · Only compatible display and backup preferences transfer. Network discovery stays unchanged.'
              )}
            </small>
          )}
          {!!settings.length && (
            <div className="z-copy">
              <strong>{l('הגדרות לשחזור', 'Settings to restore')}</strong>
              {plan.settings.appearance && (
                <small>
                  {names.appearance} · {Object.values(plan.settings.appearance).slice(0, 4).join(' · ')}
                </small>
              )}
              {plan.settings.categories && <small>{l('סגנון וסדר קטגוריות באתר','Site category styles and order')} · {plan.settings.categories.length}</small>}
            {plan.settings.rules && (
                <small>
                  {names.rules} · {plan.settings.rules.enabled ? l('פעיל', 'On') : l('כבוי', 'Off')} ·{' '}
                  {plan.settings.rules.minutes} {l('דקות', 'min')} · {l('חומרה', 'Severity')}{' '}
                  {plan.settings.rules.severity}
                </small>
              )}
              {plan.settings.daily && (
                <small>
                  {l('גיבוי יומי', 'Daily backup')} ·{' '}
                  {plan.settings.daily.enabled ? l('פעיל', 'On') : l('כבוי', 'Off')} · {plan.settings.daily.retention}{' '}
                  {l('עותקים', 'copies')}
                </small>
              )}
            </div>
          )}
          {plan.rows.length > 0 && (
            <>
              <div className="z-between">
                <strong>
                  {Object.entries(plan.counts)
                    .map(([k, n]) => names[k] + ' ' + n)
                    .join(' · ')}
                </strong>
                <Pager l={l} page={page} total={plan.rows.length} size={4} onChange={go} />
              </div>
              <div className="z-copy">
                {plan.rows.slice((page - 1) * 4, page * 4).map((d) => (
                  <small key={d.ip}>
                    <bdi>{d.ip}</bdi> · <bdi>{d.name}</bdi> · {d.group} · {names[d.mode]}
                  </small>
                ))}
              </div>
              <label className="z-checkbox">
                <input
                  type="checkbox"
                  disabled={busy}
                  checked={plan.payload.update}
                  onChange={(e) => run(() => preview(plan.payload.package, e.target.checked))}
                />
                {l(
                  'עדכון התקנים קיימים לפי IP, כולל מצב ניטור',
                  'Update existing devices by IP, including monitoring state'
                )}
              </label>
            </>
          )}
          <small>
            {l(
              'יישמר עותק לפני השינוי. התקנים חסרים בקובץ לא יימחקו. סתירות יידלגו.',
              'A recovery copy will be saved. Other devices are kept. Conflicts are skipped.'
            )}
          </small>
          <button className="z-primary" disabled={busy || (!settings.length && !changes)} onClick={() => run(apply)}>
            <RotateCcw size={16} />
            {l('אישור שחזור', 'Confirm restore')}
            {changes ? ' · ' + changes : ''}
          </button>
        </>
      ) : (
        <>
          <div className="z-copy">
            <h2>
              {scope === 'all'
                ? l('עותק לשחזור', 'Recovery copy')
                : scope === 'settings'
                  ? l('הגדרות והעדפות', 'Settings and preferences')
                  : l('העברת התקנים', 'Transfer devices')}
            </h2>
            <small>
              {scope === 'devices'
                ? l(
                    'CSV מגרסה 7 או 8, גיבוי Uptime Kuma או קובץ התקנים של HOMEii.',
                    'Version 7 or 8 CSV, Uptime Kuma backup or HOMEii device file.'
                  )
                : scope === 'settings'
                  ? l(
                      'כללי התראה, גיבוי יומי ותצוגה אישית. ניתן לטעון גם הגדרות תואמות מגרסה 7.',
                      'Incident rules, daily schedule and display preferences. Supports compatible version 7 settings.'
                    )
                  : l(
                      'התקנים בניהול HOMEii, קטגוריות, קשרים, פרופילי שירות והגדרות. ללא סיסמאות והיסטוריית מדידות.',
                      'HOMEii-managed devices, categories, links, service profiles and settings. Excludes credentials and measurement history.'
                    )}
            </small>
          </div>
          {scope === 'devices' && (
            <div className="z-pair">
              <button disabled={busy || !connected} onClick={() => add('manual')}>
                {l('הוספה ידנית', 'Add manually')}
              </button>
              <button disabled={busy || !connected} onClick={() => add('csv')}>
                {l('ייבוא CSV או Uptime Kuma', 'Import CSV or Uptime Kuma')}
              </button>
            </div>
          )}
          <div className="z-transfer-actions">
            <button
              className="z-primary"
              disabled={busy || (!connected && scope !== 'settings')}
              onClick={() =>
                run(async () => {
                  const file = await send(post, 'export', { scope, appearance });
                  saveJson(file, scope);
                  if (file.excluded)
                    setNotice(l('התקנים חיצוניים שלא נכללו', 'External devices excluded') + ' · ' + file.excluded);
                })
              }
            >
              <Download size={16} />
              {scope === 'all' ? l('הורדת גיבוי', 'Download backup') : l('ייצוא JSON', 'Export JSON')}
            </button>
            {scope === 'devices' && (
              <button
                disabled={busy || !connected}
                onClick={() =>
                  run(async () => {
                    exportInventory((await send(post, 'export', { scope })).devices);
                  })
                }
              >
                {l('ייצוא CSV', 'Export CSV')}
              </button>
            )}
            <label className="z-file-choice">
              <Upload size={16} />
              {scope === 'all' ? l('שחזור מקובץ', 'Restore from file') : l('ייבוא JSON', 'Import JSON')}
              <input
                type="file"
                aria-label={l('טעינת JSON', 'Load JSON')}
                disabled={busy || !connected}
                accept=".json,application/json"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) run(() => readFile(file));
                }}
              />
            </label>
          </div>
          {scope === 'all' && (
            <>
              <div className="z-setting">
                <strong>{l('עותקים בתוסף', 'Local copies')}</strong>
                <button
                  disabled={busy || !connected}
                  onClick={() =>
                    run(async () => {
                      const saved = await send(post, 'save', { appearance });
                      setStatus(saved);
                      pick('');
                      setNotice(l('נשמר עותק בתוסף', 'Saved locally'));
                    })
                  }
                >
                  <Archive size={16} />
                  {l('גבה עכשיו', 'Back up now')}
                </button>
              </div>
              {status?.daily && (
                <div className="z-between">
                  <label className="z-checkbox">
                    <input
                      type="checkbox"
                      checked={status.daily.enabled}
                      disabled={busy}
                      onChange={(e) => run(() => changePolicy({ ...status.daily, enabled: e.target.checked }))}
                    />
                    {l('גיבוי יומי של המנוע', 'Daily engine backup')}
                  </label>
                  <select
                    disabled={busy}
                    aria-label={l('עותקים יומיים', 'Daily copies')}
                    value={status.daily.retention}
                    onChange={(e) => run(() => changePolicy({ ...status.daily, retention: Number(e.target.value) }))}
                  >
                    {Array.from({ length: 10 }, (_, i) => (
                      <option value={i + 1} key={i}>
                        {i + 1} {l('עותקים', 'copies')}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {selected && (
                <div className="z-transfer-actions">
                  <select
                    disabled={busy}
                    aria-label={l('עותק שמור', 'Saved copy')}
                    value={selected.id}
                    onChange={(e) => pick(e.target.value)}
                  >
                    {status.files.map((f) => (
                      <option key={f.id} value={f.id}>
                        {names[f.kind]} · {date(f.created)}
                      </option>
                    ))}
                  </select>
                  <button
                    disabled={busy}
                    onClick={() => run(async () => saveJson(await send(post, 'read', { id: selected.id }), 'backup'))}
                  >
                    <Download size={16} />
                    {l('הורדה', 'Download')}
                  </button>
                  <button
                    disabled={busy || !connected}
                    onClick={() => run(async () => preview(await send(post, 'read', { id: selected.id })))}
                  >
                    <FolderOpen size={16} />
                    {l('בדיקה ושחזור', 'Review and restore')}
                  </button>
                </div>
              )}
              <details>
                <summary>{l('גיבוי מלא והיסטוריה', 'Full backup and history')}</summary>
                <p>
                  {l(
                    'ב־Home Assistant פתחו הגדרות ← מערכת ← גיבויים ובחרו בתוסף HOMEii Beta. הגיבוי המלא עוצר את הניטור זמנית. שחזור מתבצע באותו מסך. העותק היומי המקומי אינו כולל העדפות דפדפן.',
                    'In Home Assistant, open Settings → System → Backups and include HOMEii Beta. Full backup briefly stops monitoring. Restore from the same screen. Daily local copies exclude browser preferences.'
                  )}
                </p>
                <a href="?legacy=1#/dashboard">{l('סביבת העבודה הקודמת', 'Previous workspace')}</a>
              </details>
            </>
          )}
        </>
      )}
      {busy && <small role="status">{l('מעבד נתונים…', 'Processing…')}</small>}
      {notice && <small role="status">{notice}</small>}
      {result && (
        <div className="z-copy" role="status">
          <strong>
            {result.failed.length ? l('שחזור חלקי', 'Partial restore') : l('השחזור הושלם', 'Restore complete')} ·{' '}
            {result.saved} {l('התקנים', 'devices')}
          </strong>
          {result.failed.length > 0 && (
            <details>
              <summary>
                {l('לא הושלמו', 'Incomplete')} · {result.failed.length}
              </summary>
              {result.failed.map((d) => (
                <small key={d.ip}>
                  <bdi>{d.ip}</bdi> · {explain(d.reason)}
                </small>
              ))}
            </details>
          )}
        </div>
      )}
      {error && (
        <small role="alert" className="z-form-error">
          {explain(error)}
        </small>
      )}
    </section>
  );
}
