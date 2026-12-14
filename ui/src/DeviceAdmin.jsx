import { useEffect, useState } from 'react';
import { ArrowDown, ChevronUp, Network, Trash2 } from 'lucide-react';
import { api } from './api';
import { Hardware, Pager } from './NetworkViews';
import VideoInventory from './VideoInventory';
import { DeviceIconPicker } from './EquipmentArt';

function IdentityCheck({ l, post, busy, setBusy, explain }) {
  const [result, setResult] = useState(null);
  const [error, fail] = useState('');
  const [page, go] = useState(1);
  const fields = {
    name: l('שם', 'Name'),
    category: l('קטגוריה', 'Category'),
    manufacturer: l('יצרן', 'Manufacturer'),
    model: l('דגם', 'Model'),
  };
  async function compare(file) {
    if (!file) return;
    setBusy(true);
    fail('');
    setResult(null);
    go(1);
    try {
      if (file.size > 1048576) throw new Error('invalid_reference');
      setResult(await post('/engine/identity-review/check', { text: await file.text() }));
    } catch (e) {
      fail(explain(e.message));
    } finally {
      setBusy(false);
    }
  }
  const required = result && Math.ceil((result.total * 85) / 100);
  return (
    <details>
      <summary>{l('בדיקת דיוק מול רשימה מאומתת', 'Check identification accuracy')}</summary>
      <div className="z-stack">
        <small>
          {l(
            'בחרו רשימה עצמאית לפני ייבוא מלאי. ההשוואה לפי MAC בודקת את השם והקטגוריה שהמערכת מציעה, היצרן והדגם. הבדיקה אינה שומרת את הקובץ ואינה משנה התקנים.',
            'Choose an independent list before importing inventory. Compares suggested names and categories, manufacturer and model by MAC. The file is not saved and devices are unchanged.'
          )}
        </small>
        <a
          download="HOMEii-reference.csv"
          href="data:text/csv;charset=utf-8,%EF%BB%BFMAC,Name,Category,Manufacturer,Model%0D%0A"
        >
          {l('תבנית לבדיקה', 'Reference template')}
        </a>
        <label>
          {l('רשימה מאומתת · CSV', 'Reference list · CSV')}
          <input
            type="file"
            disabled={busy}
            accept=".csv"
            onChange={(e) => {
              const file = e.target.files[0];
              e.target.value = '';
              compare(file);
            }}
          />
        </label>
        {error && <small role="alert">{error}</small>}
        {result && (
          <>
            <div className="z-between" role="status">
              <strong>
                {l('התאמות מלאות', 'Full matches')} ·{' '}
                <bdi>
                  {result.matched}/{result.total}
                </bdi>
              </strong>
              <span>
                {result.matched >= required
                  ? l('עבר את יעד 85%', '85% target met')
                  : l('חסרות ליעד 85%', 'Needed for 85%') + ' · ' + (required - result.matched)}
              </span>
            </div>
            <progress
              max={result.total}
              value={result.matched}
              aria-label={l('דיוק הזיהוי', 'Identification accuracy')}
              style={{ width: '100%', accentColor: '#b38b71', height: 7 }}
            />
            {result.differences.slice((page - 1) * 5, page * 5).map((d) => (
              <div key={d.mac} className="z-copy">
                <strong>
                  <bdi>{d.name}</bdi> · <bdi>{d.mac}</bdi>
                </strong>
                {d.reason === 'different' ? (
                  Object.entries(d.fields).map(([k, [expected, actual]]) => (
                    <small key={k}>
                      {fields[k]} · {l('צפוי', 'Expected')} <bdi>{expected}</bdi> · {l('זוהה', 'Found')}{' '}
                      <bdi>{actual || '—'}</bdi>
                    </small>
                  ))
                ) : (
                  <small>
                    {d.reason === 'missing'
                      ? l('לא נמצאה התאמת MAC', 'No MAC match')
                      : l('התאמה כפולה או סותרת', 'Duplicate or conflicting match')}
                  </small>
                )}
              </div>
            ))}
            <Pager page={page} total={result.differences.length} size={5} onChange={go} l={l} />
          </>
        )}
      </div>
    </details>
  );
}

export function IdentityReview({ l, post, busy, setBusy, explain, refresh, focus, openDevice }) {
  const [revision, reload] = useState(0);
  const [data, setData] = useState(null);
  const [selected, select] = useState([]);
  const [page, go] = useState(1);
  const [error, fail] = useState('');
  const [saved, count] = useState(0);
  const [scope, setScope] = useState('all');
  const [query, search] = useState('');
  const size = 6;
  const matched = (d) => Object.keys(d.changes).length > 0;
  useEffect(() => {
    let canceled = false;
    api('/engine/identity-review')
      .then((result) => {
        if (canceled) return;
        const priority = (d) => (matched(d) ? 0 : d.candidate ? 1 : 2);
        const rows = result.rows.filter((d) => !focus || d.id === focus).sort((a, b) => priority(a) - priority(b));
        setData({ ...result, rows });
        setScope('all');
        select(rows.filter(matched).map((d) => d.id));
      })
      .catch(() => {
        if (!canceled) setData(false);
      });
    return () => {
      canceled = true;
    };
  }, [revision, focus]);
  if (!data)
    return (
      <p role="status">
        {data === false
          ? l('טעינת המלאי נכשלה', 'Inventory unavailable')
          : l('בודק את המלאי…', 'Checking inventory…')}
      </p>
    );
  const incomplete = (d) =>
    d.uncategorized || d.conflict || !d.manufacturer || d.inferred_maker || !d.model || !d.name || d.name === d.ip;
  const filters = {
    all: () => true,
    gaps: incomplete,
    conflict: (d) => d.conflict,
    ready: matched,
    alternatives: (d) => d.alternative,
    links: (d) => d.link,
  };
  const rows = data.rows
    .filter(filters[scope])
    .filter((d) =>
      [d.ip, d.mac, d.name, d.manufacturer, d.vendor, d.model, d.reported, d.alternative, d.candidate, ...d.groups]
        .join(' ')
        .toLowerCase()
        .includes(query.trim().toLowerCase())
    );
  const current = Math.min(page, Math.max(1, Math.ceil(rows.length / size)));
  const apply = async () => {
    setBusy(true);
    fail('');
    const done = new Map();
    try {
      for (const { id, ip, mac, name, groups, changes, candidate, link } of rows) {
        if (!selected.includes(id)) continue;
        try {
          const edit =
            scope === 'links'
              ? { parent: link.id, link }
              : {
                  ...changes,
                  ...(!Object.keys(changes).length && candidate ? { group: candidate } : {}),
                };
          await post('/engine/hosts/' + id + '/update', { ...edit, expected: { ip, mac, name, groups } });
          done.set(id, edit);
          count((n) => n + 1);
        } catch (e) {
          fail(ip + ' · ' + explain(e.message));
          if ([401, 403].includes(e.status) || e.message === 'engine_unreachable') break;
        }
      }
    } finally {
      setData({
        ...data,
        rows: data.rows.map((d) => {
          const edit = done.get(d.id);
          if (!edit) return d;
          if (edit.parent) return { ...d, link: null };
          return {
            ...d,
            name: edit.name || d.name,
            changes: {},
            ...(edit.group ? { groups: [edit.group], uncategorized: false, candidate: '' } : {}),
          };
        }),
      });
      select(selected.filter((id) => !done.has(id)));
      setBusy(false);
      if (done.size) refresh();
    }
  };
  return (
    <div className="z-stack z-review-layout">
      <div className="z-review-tools">
        <button
          disabled={busy}
          onClick={() => {
            setData(null);
            go(1);
            search('');
            select([]);
            reload((n) => n + 1);
          }}
        >
          {l('בדיקה חוזרת', 'Check again')}
        </button>
        <IdentityCheck key={revision} {...{ l, post, busy, setBusy, explain }} />
        <VideoInventory
          {...{ l, post, busy, setBusy, explain }}
          onSaved={() => {
            refresh();
            go(1);
            reload((n) => n + 1);
          }}
        />
      </div>
      {!data.rows.length && focus && (
        <small>{l('ההתקן אינו נמצא במלאי הנוכחי', 'Device not in current inventory')}</small>
      )}
      {!!data.rows.length && (
        <>
          <div className="z-pair">
            {[
              [l('קטגוריה משויכת', 'Categorized'), (d) => !d.uncategorized],
              [l('שם תצוגה', 'Named'), (d) => d.name && d.name !== d.ip],
              [l('יצרן מדווח', 'Reported maker'), (d) => d.manufacturer && !d.inferred_maker],
              [l('דגם', 'Model'), (d) => d.model],
            ].map(([label, present]) => {
              const total = data.rows.length;
              const n = data.rows.filter((d) => !d.conflict && present(d)).length;
              return (
                <div className="z-copy" key={label}>
                  <small>
                    {label} ·{' '}
                    <bdi>
                      {n}/{total}
                    </bdi>
                  </small>
                  <progress
                    aria-label={label}
                    value={n}
                    max={total}
                    style={{ width: '100%', height: 6, accentColor: '#b38b71' }}
                  />
                </div>
              );
            })}
          </div>
          <div className="z-pair">
            {!focus && (
              <input
                type="search"
                disabled={busy}
                value={query}
                placeholder={l('חיפוש שם, כתובת או דגם', 'Find name, address or model')}
                aria-label={l('חיפוש זיהוי', 'Find identity')}
                onChange={(e) => {
                  search(e.target.value);
                  go(1);
                  select([]);
                }}
              />
            )}
            <select
              aria-label={l('סינון זיהויים', 'Filter identity review')}
              value={scope}
              disabled={busy}
              onChange={(e) => {
                setScope(e.target.value);
                go(1);
                select([]);
              }}
            >
              {Object.entries({
                all: l('כל המלאי', 'All inventory'),
                gaps: l('מידע חסר', 'Missing information'),
                conflict: l('סתירות בזיהוי', 'Identity conflicts'),
                ready: l('הצעות לעדכון', 'Suggested updates'),
                alternatives: l('הצעה לקטגוריה אחרת', 'Alternative categories'),
                links: l('קישורים למתגים', 'Switch links'),
              }).map(([key, label]) => (
                <option key={key} value={key}>
                  {label} · {data.rows.filter(filters[key]).length}
                </option>
              ))}
            </select>
          </div>
        </>
      )}
      <small>
        {scope === 'links'
          ? l(
              'התאמה יחידה לפי המלאי. בדקו את המתג והפורט לפני אישור. השיוך משמש למפת הקשרים ולאבחון ניתוקים.',
              'Unique inventory matches. Verify the switch and port before linking devices for topology and outage diagnosis.'
            )
          : l(
              'המערכת בודקת את כל ההתקנים. להחלפת קטגוריה קיימת או לתיקון ידני לחצו על עריכה.',
              'All devices are checked. Use Edit to change an existing category or correct a label.'
            )}
      </small>
      {!data.registry && (
        <small>
          {l(
            'אין כרגע התאמות מ־Home Assistant. בדקו סנכרון זיהוי בהגדרות החיבור.',
            'No current Home Assistant matches. Check identity sync in connection settings.'
          )}
        </small>
      )}
      <div className="z-between">
        <button disabled={busy || !selected.length} className="z-primary" onClick={apply}>
          {l('החל על הנבחרים', 'Apply selected')} · {selected.length}
        </button>
        <button
          disabled={busy}
          onClick={() =>
            select(selected.length ? [] : (scope === 'links' ? rows : rows.filter(matched)).map((d) => d.id))
          }
        >
          {selected.length
            ? l('נקה בחירה', 'Clear selection')
            : scope === 'links'
              ? l('בחר קישורים', 'Select links')
              : l('בחר זיהויים', 'Select matches')}
        </button>
      </div>
      {saved > 0 && (
        <strong role="status">
          {l('עודכנו', 'Updated')} · {saved}
        </strong>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="z-review-results">
        {rows.slice((current - 1) * size, current * size).map((d) => {
          const hint = !matched(d) && d.candidate;
          const state =
            d.conflict && !d.identity_changed
              ? l('סתירה בין מקורות', 'Sources disagree')
              : d.identity_changed
                ? l('כתובת חומרה השתנתה', 'Hardware address changed')
                : matched(d)
                  ? l('זיהוי לפי שם או דגם', 'Name or model match')
                  : hint
                    ? l('הערכה לפי יצרן', 'Vendor estimate')
                    : d.video_hint?.protocol
                      ? l('דיווח לפי IP בלבד', 'IP-only report')
                      : d.alternative
                        ? d.estimated
                          ? l('הערכה לפי יצרן', 'Vendor estimate')
                          : l('קטגוריה שונה', 'Different category')
                        : !d.mac
                          ? l('חסרה כתובת MAC', 'MAC unavailable')
                          : !d.model && !d.reported
                            ? l('חסרים שם ודגם מהציוד', 'No reported name or model')
                            : l('אין שינוי מוצע', 'No change suggested');
          return (
            <div key={d.id} className="z-review-row">
              <label className="z-checkbox z-bulk">
                <input
                  type="checkbox"
                  disabled={busy || (scope !== 'links' && !matched(d) && !hint)}
                  checked={selected.includes(d.id)}
                  onChange={(e) =>
                    select(e.target.checked ? [...selected, d.id] : selected.filter((id) => id !== d.id))
                  }
                />
                {scope === 'links' ? (
                  <span className="z-copy">
                    <strong>
                      <bdi>{d.name}</bdi> · {l('דרך', 'via')} <bdi>{d.link.name}</bdi>
                    </strong>
                    <small>
                      <bdi>{d.ip}</bdi> · <bdi>{d.link.ip}</bdi>
                      {d.link.port && ' · ' + l('פורט', 'Port') + ' ' + d.link.port}
                    </small>
                  </span>
                ) : (
                  <span className="z-copy">
                    <strong>
                      {[d.changes.name || d.name, d.changes.group || hint || d.groups.join(', ')]
                        .filter(Boolean)
                        .join(' · ')}
                    </strong>
                    <small>
                      {[d.ip, d.manufacturer || d.vendor, d.model, d.source, state].filter(Boolean).join(' · ')}
                    </small>
                    {d.alternative && (
                      <small>
                        {l('הצעה', 'Suggestion')} · {d.alternative}
                      </small>
                    )}
                    {d.video_hint?.protocol && (
                      <small>
                        <bdi>
                          {[d.video_hint.protocol, d.video_hint.name, d.video_hint.manufacturer, d.video_hint.model]
                            .filter(Boolean)
                            .join(' · ')}
                        </bdi>
                      </small>
                    )}
                    {d.reported && d.reported !== d.name && !d.changes.name && (
                      <small>
                        {l('שם מדווח', 'Reported name')} · <bdi>{d.reported}</bdi>
                      </small>
                    )}
                  </span>
                )}
              </label>
              {openDevice && scope !== 'links' && (
                <button disabled={busy} onClick={() => openDevice(d, 'edit')}>
                  {l('עריכה', 'Edit')}
                </button>
              )}
            </div>
          );
        })}
      </div>
      <Pager {...{ l }} page={current} total={rows.length} size={size} onChange={go} />
    </div>
  );
}

function useNodes(updated) {
  const [data, setData] = useState(null);
  useEffect(() => {
    let canceled = false;
    api('/engine/topology')
      .then((r) => {
        if (!canceled) setData(r.nodes || []);
      })
      .catch(() => {
        if (!canceled) setData(false);
      });
    return () => {
      canceled = true;
    };
  }, [updated]);
  return data;
}

export function Topology({ l, stale, updated, openDevice }) {
  const nodes = useNodes(updated);
  const [id, setId] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  if (stale || nodes === false) return <p role="alert">{l('מפת הקשרים אינה זמינה', 'Topology unavailable')}</p>;
  if (!nodes) return <p>{l('טוען קשרים…', 'Loading links…')}</p>;
  const lookup = new Map(nodes.map((n) => [n.id, n]));
  const parents = new Set(nodes.map((n) => n.parent).filter(Boolean));
  const selected = lookup.get(id);
  const children = nodes
    .filter((n) =>
      query
        ? (n.name + ' ' + n.ip).toLowerCase().includes(query.toLowerCase())
        : selected
          ? n.parent === id
          : !lookup.has(n.parent)
    )
    .sort((a, b) => Number(parents.has(b.id)) - Number(parents.has(a.id)));
  const current = Math.min(page, Math.max(1, Math.ceil(children.length / 12)));
  function focus(next) {
    setQuery('');
    setId(next || '');
    setPage(1);
  }
  return (
    <section className="z-section z-stack">
      <div className="z-toolbar">
        {selected && (
          <button onClick={() => focus(selected.parent)}>
            <ChevronUp size={16} />
            {lookup.get(selected.parent)?.name || l('כל הרשת', 'Network')}
          </button>
        )}
        <input
          type="search"
          aria-label={l('חיפוש במפה', 'Search map')}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(1);
          }}
          placeholder={l('חיפוש במפה', 'Search map')}
        />
      </div>
      {!query && (
        <div className="z-hub">
          {selected ? (
            <button className={'z-' + selected.status} onClick={() => openDevice(selected)}>
              <Hardware device={selected} />
              <span className="z-state">{selected.name}</span>
            </button>
          ) : (
            <Network />
          )}
          <small>
            {selected ? selected.ip : l('קשרים שהוגדרו בכרטיסי ההתקנים', 'Links configured on device cards')}
          </small>
          {!!children.length && <ArrowDown />}
        </div>
      )}
      <div className="z-branches">
        {children.slice((current - 1) * 12, current * 12).map((d) => (
          <button
            key={d.id}
            className={'z-branch z-' + d.status}
            onClick={() => (parents.has(d.id) || query ? focus(d.id) : openDevice(d))}
          >
            <Hardware device={d} />
            <span className="z-copy">
              <strong>{d.name}</strong>
              <small>{d.ip}</small>
            </span>
            <span className="z-state">{parents.has(d.id) && <Network size={14} />}</span>
          </button>
        ))}
      </div>
      {!children.length && <small>{l('אין התקנים נוספים בתצוגה', 'No further devices in this view')}</small>}
      <Pager {...{ l }} size={12} page={current} total={children.length} onChange={setPage} />
    </section>
  );
}

export function DeviceEditor({ device, groups, l, busy, save, pause, remove, suggestion }) {
  const nodes = useNodes();
  const initial = device.groups[0] || '';
  const [category, choose] = useState(initial);
  const [custom, setCustom] = useState('');
  const destination = category === ':new:' ? custom.trim() : category === ':restore:' ? '' : category;
  const choices = [
    ...new Set([...device.groups, ...groups.map((g) => g.name), device.suggested_group, suggestion].filter(Boolean)),
  ];
  const displayOnly = !device.managed || device.category_override || device.groups.length > 1;
  function submit(e) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const changes = {};
    for (const key of ['name', 'ip', 'location', 'icon', 'parent']) {
      if (data.has(key) && data.get(key).trim() !== (device[key] || '')) changes[key] = data.get(key).trim();
    }
    if (data.has('critical') !== Boolean(device.critical)) changes.critical = data.has('critical');
    if (destination !== initial || category === ':restore:') changes.category = destination;
    if (!busy && (category !== ':new:' || destination)) save(changes);
  }
  const missingParent = device.parent && !nodes?.some?.((n) => n.id === device.parent);
  return (
    <>
      <form className="z-editor" onSubmit={submit}>
        <div className="z-editor-fields">
          <label>
            {l('שם', 'Name')}
            <input name="name" dir="auto" required maxLength={128} defaultValue={device.name} />
          </label>
          <label>
            {l('כתובת IP', 'IP address')}
            <input name="ip" required maxLength={64} dir="ltr" defaultValue={device.ip} disabled={!device.managed} />
          </label>
          <div className="z-category-field">
            <label>
              {l('קטגוריה', 'Category')}
              <select value={category} onChange={(e) => choose(e.target.value)}>
                {!initial && <option value="">{l('ללא קטגוריה', 'Ungrouped')}</option>}
                {choices.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
                <option value=":new:">{l('＋ קטגוריה חדשה', '＋ New category')}</option>
                {device.category_override && (
                  <option value=":restore:">{l('חזרה לקבוצות Zabbix', 'Restore Zabbix groups')}</option>
                )}
              </select>
            </label>
            {category !== ':new:' ? (
              <button type="button" onClick={() => choose(':new:')}>
                {l('＋ חדשה', '＋ New')}
              </button>
            ) : (
              <label>
                {l('שם הקטגוריה', 'Category name')}
                <input
                  autoFocus
                  required
                  maxLength={128}
                  value={custom}
                  onChange={(e) => setCustom(e.target.value)}
                />
              </label>
            )}
          </div>
          {suggestion && category !== suggestion && (
            <button type="button" onClick={() => choose(suggestion)}>
              {l('שימוש בהצעה', 'Use suggestion')} · {suggestion}
            </button>
          )}
          {displayOnly && (
            <small className="z-editor-note">
              {l(
                'הקטגוריה נשמרת ב־HOMEii. קבוצות Zabbix נשמרות כפי שהן.',
                'HOMEii category only. Zabbix memberships are preserved.'
              )}
            </small>
          )}
          <label>
            {l('מיקום', 'Location')}
            <input name="location" maxLength={255} defaultValue={device.location} />
          </label>
          {Array.isArray(nodes) && (
            <label>
              {l('מחובר דרך', 'Upstream device')}
              <select name="parent" defaultValue={device.parent || ''}>
                <option value="">{l('חיבור עצמאי', 'Independent')}</option>
                {missingParent && <option value={device.parent}>#{device.parent}</option>}
                {nodes
                  .filter((n) => n.id !== device.id)
                  .map((n) => (
                    <option value={n.id} key={n.id}>
                      {n.name} · {n.ip}
                    </option>
                  ))}
              </select>
            </label>
          )}
          <label className="z-checkbox">
            <input type="checkbox" name="critical" defaultChecked={device.critical} />
            {l('התקן קריטי', 'Critical device')}
          </label>
        </div>
        <DeviceIconPicker {...{ device, l }} group={destination} />
        <div className="z-between z-save-row">
          <button className="z-primary" disabled={busy || (category === ':new:' && !destination)}>
            {l('שמירה', 'Save')}
          </button>
          <button type="button" disabled={busy} onClick={pause}>
            {device.paused ? l('חדש ניטור', 'Resume monitoring') : l('השהה ניטור', 'Pause monitoring')}
          </button>
        </div>
      </form>
      <RemoveDevice {...{ device, busy, l, remove }} />
    </>
  );
}

export function RemoveDevice({ device, l, remove, busy }) {
  const [value, setValue] = useState('');
  if (!device.managed) return null;
  return (
    <details className="z-remove">
      <summary>
        <Trash2 size={14} /> {l('מחיקת התקן', 'Delete device')}
      </summary>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          remove(value);
        }}
      >
        <label>
          {l(
            'המחיקה כוללת היסטוריית מדידות. לאישור הקלד את הכתובת',
            'This removes measurement history. Type the address to confirm'
          )}{' '}
          <bdi>{device.ip}</bdi>
          <input dir="ltr" value={value} autoComplete="off" onChange={(e) => setValue(e.target.value)} />
        </label>
        <button disabled={busy || value !== device.ip || !value}>{l('מחיקה לצמיתות', 'Permanently delete')}</button>
      </form>
    </details>
  );
}

export function BulkEditor({ groups, group, l, post, refresh, close, busy, setBusy, explain }) {
  const nodes = useNodes();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState(group ?? '*');
  const [ids, setIds] = useState([]);
  const [field, setField] = useState('group');
  const [value, setValue] = useState('');
  const [count, setCount] = useState(0);
  const [failed, setFailed] = useState({});
  const [page, setPage] = useState(1);
  if (!nodes)
    return <p>{nodes === false ? l('טעינת ההתקנים נכשלה', 'Could not load inventory') : l('טוען…', 'Loading…')}</p>;
  const matched = nodes.filter(
    (d) =>
      (filter === '*' || (d.groups.length ? d.groups : ['']).includes(filter)) &&
      (d.name + ' ' + d.ip).toLowerCase().includes(query.toLowerCase())
  );
  const visible = matched.slice((page - 1) * 20, page * 20);
  const all = visible.length > 0 && visible.every((d) => ids.includes(d.id));
  const names = new Map(nodes.map((n) => [n.id, n.name]));
  async function apply(e) {
    e.preventDefault();
    if (!ids.length || busy || !value.trim()) return;
    setBusy(true);
    setFailed({});
    const errors = {},
      success = [];
    try {
      for (const id of ids) {
        try {
          await post('/engine/hosts/' + id + '/update', {
            [field === 'group' ? 'category' : field]: ['critical', 'paused'].includes(field)
              ? value === 'yes'
              : value.trim(),
          });
          success.push(id);
          setCount((c) => c + 1);
        } catch (err) {
          errors[id] = explain(err.message);
          if (err.status === 401 || err.status === 403 || err.message === 'engine_unreachable') break;
        }
      }
      setFailed(errors);
      setIds(ids.filter((id) => !success.includes(id)));
      if (success.length) refresh();
    } finally {
      setBusy(false);
    }
  }
  function pick(rowIds, checked) {
    const next = ids.filter((id) => !rowIds.includes(id));
    setIds(checked ? [...next, ...rowIds] : next);
  }
  return (
    <form onSubmit={apply}>
      <div className="z-pair">
        <input
          aria-label={l('חיפוש התקנים', 'Find devices')}
          disabled={busy}
          placeholder={l('שם או כתובת', 'Name or IP')}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setPage(1);
          }}
        />
        <select
          aria-label={l('סינון קטגוריות', 'Filter groups')}
          disabled={busy}
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
            setPage(1);
          }}
        >
          <option value="*">{l('כל הקטגוריות', 'All categories')}</option>
          {groups.map((g) => (
            <option value={g.name} key={g.name}>
              {g.name || l('ללא קטגוריה', 'Ungrouped')}
            </option>
          ))}
        </select>
      </div>
      <div className="z-between">
        <label className="z-checkbox">
          <input
            disabled={busy || !visible.length}
            type="checkbox"
            checked={all}
            onChange={(e) =>
              pick(
                visible.map((d) => d.id),
                e.target.checked
              )
            }
          />
          {l('כל העמוד', 'Select page')}
        </label>
        <Pager {...{ l, page }} total={matched.length} size={20} onChange={setPage} />
      </div>
      <div className="z-candidates">
        {visible.map((d) => (
          <label key={d.id} className="z-checkbox z-bulk">
            <input
              type="checkbox"
              disabled={busy}
              checked={ids.includes(d.id)}
              onChange={(e) => pick([d.id], e.target.checked)}
            />
            {d.name}
            <bdi>{d.ip}</bdi>
          </label>
        ))}
      </div>
      <div className="z-pair">
        <select
          disabled={busy}
          aria-label={l('שדה', 'Property')}
          value={field}
          onChange={(e) => {
            setField(e.target.value);
            setValue('');
          }}
        >
          <option value="group">{l('קטגוריה', 'Category')}</option>
          <option value="location">{l('מיקום', 'Location')}</option>
          <option value="critical">{l('חשיבות קריטית', 'Critical priority')}</option>
          <option value="paused">{l('השהיית ניטור', 'Pause monitoring')}</option>
        </select>
        {['paused', 'critical'].includes(field) ? (
          <select
            required
            disabled={busy}
            aria-label={l('ערך', 'Value')}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          >
            <option value="">{l('בחירה', 'Select')}</option>
            <option value="yes">{l('כן', 'Yes')}</option>
            <option value="no">{l('לא', 'No')}</option>
          </select>
        ) : (
          <input
            required
            disabled={busy}
            maxLength={128}
            aria-label={l('ערך חדש', 'New value')}
            list={field === 'group' ? 'group-options' : undefined}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={l('ערך חדש', 'New value')}
          />
        )}
        <datalist id="group-options">
          {groups.map((g) => (
            <option key={g.name} value={g.name} />
          ))}
        </datalist>
      </div>
      {count > 0 && (
        <small role="status">
          {l('עודכנו', 'Updated')} · {count}
        </small>
      )}
      {Object.entries(failed).map(([id, error]) => (
        <small key={id} role="alert">
          {names.get(id)} · {error}
        </small>
      ))}
      {count && !ids.length ? (
        <button type="button" onClick={close}>
          {l('סיום', 'Done')}
        </button>
      ) : (
        <button className="z-primary" disabled={busy || !ids.length || !value.trim()}>
          {l('עדכון התקנים', 'Update devices')} ({ids.length})
        </button>
      )}
    </form>
  );
}

export function Telemetry({ device, l, admin, stale, post, explain }) {
  const [protocol, setProtocol] = useState('3');
  const [metrics, setMetrics] = useState(null);
  const [reload, setReload] = useState(0);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (stale) return;
    let gone = false;
    const read = () =>
      api('/engine/hosts/' + device.id + '/metrics')
        .then((r) => {
          if (!gone) setMetrics(r.metrics || []);
        })
        .catch(() => {
          if (!gone) setMetrics(false);
        });
    read();
    const interval = setInterval(read, 30000);
    return () => {
      gone = true;
      clearInterval(interval);
    };
  }, [device.id, reload, stale]);
  const labels = {
    cpu: l('מעבד', 'CPU'),
    memory: l('זיכרון', 'Memory'),
    temperature: l('טמפרטורה', 'Temperature'),
    in: l('תעבורה נכנסת', 'Inbound'),
    out: l('תעבורה יוצאת', 'Outbound'),
    poe: l('ניצול PoE באחוזים', 'PoE used %'),
    poe_w: l('הספק PoE בוואט', 'PoE watts'),
    ports_down: l('פורטים נדרשים למטה', 'Required links down'),
    port_errors: l('שגיאות בדקה', 'Errors per minute'),
    load: l('עומס באחוזים', 'Load %'),
    rssi: l('קליטה ב־dBm', 'Signal dBm'),
    clients: l('לקוחות', 'Clients'),
    disconnects: l('ניתוקים ב־5 דקות', 'Disconnects / 5 min'),
    free_disk: l('אחסון פנוי באחוזים', 'Free storage %'),
    battery: l('סוללה באחוזים', 'Battery %'),
    fps: l('תמונות לשנייה', 'Frames per second'),
    retention: l('ימי הקלטה', 'Days recorded'),
    channels_down: l('ערוצים למטה', 'Channels down'),
    jitter: l('שונות השהיה במ״ש', 'Jitter ms'),
  };
  const canSetup = admin && device.managed && !stale;
  if (stale || (!metrics?.length && !canSetup)) return null;
  return (
    <div className="z-stack">
      {metrics === false && <small>{l('המדדים אינם זמינים', 'Metrics unavailable')}</small>}
      {!!metrics?.length && (
        <div className="z-telemetry">
          {metrics.map((m) => (
            <div key={m.id}>
              <small>{m.managed ? labels[m.field] : m.label}</small>
              <bdi dir="ltr">
                {m.value == null
                  ? '—'
                  : new Intl.NumberFormat('en', { maximumFractionDigits: 2, notation: 'compact' }).format(m.value) +
                    ' ' +
                    m.unit}
              </bdi>
              {['cpu', 'memory'].includes(m.field) && m.value != null && <meter min="0" max="100" value={m.value} />}
            </div>
          ))}
        </div>
      )}
      {canSetup && (
        <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)}>
          <summary>{l('מדדים נוספים באמצעות SNMP', 'Additional SNMP metrics')}</summary>
          {open && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                const form = new FormData(e.currentTarget);
                const oids = Object.fromEntries(
                  Object.keys(labels)
                    .filter((k) => form.get(k)?.trim())
                    .map((k) => [k, form.get(k).trim()])
                );
                if (!Object.keys(oids).length) {
                  setError('invalid_oid');
                  return;
                }
                setSaving(true);
                setError('');
                try {
                  await post('/engine/hosts/' + device.id + '/metrics', {
                    oids,
                    version: Number(protocol),
                    community: form.get('community'),
                    username: form.get('username'),
                    auth: form.get('auth'),
                    privacy: form.get('privacy'),
                  });
                  setReload((n) => n + 1);
                  setOpen(false);
                } catch (err) {
                  setError(err.message);
                } finally {
                  setSaving(false);
                }
              }}
            >
              <small>
                {l(
                  'הזן רק את מזהי ה־OID הרצויים לפי היצרן. ערכים באחוזים, מעלות צלזיוס ומוני בתים. ממשק קיים נשמר.',
                  'Enter vendor OIDs for percentages, Celsius or byte counters. The existing interface is reused.'
                )}
              </small>
              <label>
                {l('לממשק חדש בלבד', 'New interfaces only')}
                <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
                  <option value="3">SNMPv3 · SHA-256 / AES-128</option>
                  <option value="2">SNMPv2c</option>
                </select>
              </label>
              {protocol === '3' ? (
                <>
                  <label>
                    {l('משתמש לקריאה בלבד', 'Read-only user')}
                    <input name="username" autoComplete="off" />
                  </label>
                  <div className="z-pair">
                    <label>
                      {l('סיסמת אימות', 'Authentication passphrase')}
                      <input type="password" name="auth" autoComplete="new-password" />
                    </label>
                    <label>
                      {l('סיסמת הצפנה', 'Privacy passphrase')}
                      <input type="password" name="privacy" autoComplete="new-password" />
                    </label>
                  </div>
                </>
              ) : (
                <label>
                  {l('קהילה לקריאה בלבד לממשק SNMPv2c חדש', 'Read-only community for a new SNMPv2c interface')}
                  <input name="community" type="password" autoComplete="new-password" maxLength="128" />
                </label>
              )}
              <details open>
                <summary>{l('מדדי מערכת ותעבורה', 'System and traffic')}</summary>
                <div className="z-pair">
                  {Object.entries(labels)
                    .slice(0, 5)
                    .filter(([key]) => !metrics?.length || !metrics.some((m) => m.managed && m.field === key))
                    .map(([key, label]) => (
                      <label key={key}>
                        {label}
                        <input name={key} dir="ltr" maxLength="180" placeholder="OID" />
                      </label>
                    ))}
                </div>
              </details>
              <details>
                <summary>{l('מתג, הקלטה וציוד חכם', 'Switch, recorder and smart devices')}</summary>
                <div className="z-pair">
                  {Object.entries(labels)
                    .slice(5)
                    .filter(([key]) => !metrics?.some?.((m) => m.managed && m.field === key))
                    .map(([key, label]) => (
                      <label key={key}>
                        {label}
                        <input name={key} dir="ltr" placeholder="OID" maxLength="180" />
                      </label>
                    ))}
                </div>
              </details>
              {error && (
                <p role="alert" className="z-form-error">
                  {explain(error)}
                </p>
              )}
              <button disabled={saving}>{l('הוספת מדדים', 'Add metrics')}</button>
            </form>
          )}
        </details>
      )}
    </div>
  );
}
