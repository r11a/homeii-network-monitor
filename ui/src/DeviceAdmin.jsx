import { confidenceLabel } from './NetworkViews';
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

export function IdentityReview({ l, post, busy, setBusy, explain, refresh, openDevice, editSelection }) {
  const [revision, reload] = useState(0);
  const [scanSummary, setScanSummary] = useState('');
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
    api('/engine/identity-review' + (revision ? '?refresh=true' : ''))
      .then((result) => {
        if (canceled) return;
        const priority = (d) => (matched(d) ? 0 : d.candidate ? 1 : 2);
        const rows = [...result.rows].sort((a, b) => priority(a) - priority(b));
        setData({ ...result, rows });
        setScope('all');
        select(rows.filter(matched).map((d) => d.id));
        search('');
        go(1);
      })
      .catch(() => {
        if (!canceled) setData(false);
      });
    return () => {
      canceled = true;
    };
  }, [revision]);
  if (data === false)
    return (
      <button onClick={() => reload((n) => n + 1)}>
        {l('טעינת המלאי נכשלה · נסו שוב', 'Inventory unavailable · Retry')}
      </button>
    );
  if (!data) return <p role="status">{l('בודק את המלאי…', 'Checking inventory…')}</p>;
  const incomplete = (d) =>
    d.uncategorized || d.conflict || !d.manufacturer || d.inferred_maker || !d.model || !d.name || d.name === d.ip;
  const filters = {
    all: () => true,
    gaps: incomplete,
    conflict: (d) => d.conflict,
    ready: matched,
    estimates: (d) => d.candidate && d.estimated,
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
  const pageRows = rows.slice((current - 1) * size, current * size);
  const matches = scope === 'links' ? rows : rows.filter(matched);
  const chosen = rows.filter((d) => selected.includes(d.id));
  const canApply = chosen.length > 0 && chosen.every((d) => scope === 'links' || matched(d) || d.candidate);
  const canEdit = scope !== 'links' && editSelection;
  async function checkAgain(video) {
    setBusy(true);
    fail('');
    setScanSummary('');
    try {
      if (video) {
        setScanSummary(l('מחפש ברשת המקומית…', 'Checking the local network…'));
        const report = await post('/engine/discovery/video');
        setScanSummary(
          l('ענו ברשת', 'Responded') +
            ' · ' +
            report.devices.length +
            ' / ' +
            l('הושלמו פרטים', 'Updated') +
            ' · ' +
            report.updated
        );
        refresh();
      }
      setData(null);
      count(0);
      reload((n) => n + 1);
    } catch (e) {
      setScanSummary('');
      fail(explain(e.message));
    } finally {
      setBusy(false);
    }
  }
  const apply = async () => {
    if (!canApply || busy) return;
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
        <button disabled={busy} onClick={() => checkAgain(false)}>
          {l('בדיקה חוזרת', 'Check again')}
        </button>
        <button disabled={busy} onClick={() => checkAgain(true)}>
          {l('גילוי ברשת', 'Discover on LAN')} · <bdi>ONVIF / SADP</bdi>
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
      {!data.rows.length && <small>{l('אין התקנים במלאי', 'No devices in inventory')}</small>}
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
                estimates: l('הערכות לפי יצרן', 'Vendor estimates'),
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
      {scope === 'links' ? (
        <small>{l('בדקו את המתג והפורט לפני אישור הקישור.', 'Verify the switch and port before linking.')}</small>
      ) : (
        <small role="status">
          {scanSummary ||
            (!matches.length
              ? l(
                  'אין עדכונים ודאיים. אפשר לבחור התקנים לעריכה ידנית.',
                  'No confirmed updates. Select devices for manual editing.'
                )
              : l('בחרו הצעות להחלה או התקנים לעריכה.', 'Choose suggestions to apply or devices to edit.'))}
          {!data.registry &&
            ' · ' +
              ({
                missing: l('טרם התקבל סנכרון מ־Home Assistant', 'No sync received from Home Assistant'),
                expired: l('סנכרון Home Assistant אינו עדכני', 'Home Assistant sync is out of date'),
              }[data.registry_state] || l('אין התאמות מ־Home Assistant', 'No Home Assistant matches'))}
        </small>
      )}
      <div className="z-review-tools">
        {(!canEdit || canApply || matches.length > 0) && (
          <button disabled={busy || !canApply} className="z-primary" onClick={apply}>
            {l('החל על הנבחרים', 'Apply selected')} · {canApply ? selected.length : 0}
          </button>
        )}
        {canEdit && chosen.length > 0 && (
          <button
            disabled={busy}
            className={!canApply ? 'z-primary' : ''}
            onClick={() =>
              chosen.length === 1 ? openDevice(chosen[0], 'edit') : editSelection(chosen.map((d) => d.id))
            }
          >
            {l('עריכת הבחירה', 'Edit selection')} · {chosen.length}
          </button>
        )}
        {selected.length > 0 ? (
          <button disabled={busy} onClick={() => select([])}>
            {l('נקה בחירה', 'Clear selection')}
          </button>
        ) : matches.length > 0 ? (
          <button disabled={busy} onClick={() => select(matches.map((d) => d.id))}>
            {scope === 'links' ? l('בחר קישורים', 'Select links') : l('בחר זיהויים', 'Select matches')}
          </button>
        ) : (
          canEdit &&
          pageRows.length > 0 && (
            <button disabled={busy} onClick={() => editSelection(pageRows.map((d) => d.id))}>
              {l('עריכת העמוד', 'Edit page')} · {pageRows.length}
            </button>
          )
        )}
      </div>
      {saved > 0 && (
        <strong role="status">
          {l('עודכנו', 'Updated')} · {saved}
        </strong>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="z-review-results">
        {pageRows.map((d) => {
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
                  disabled={busy}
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
                      {[d.ip, d.manufacturer || d.vendor, d.model, d.source, confidenceLabel(d.confidence,l), state].filter(Boolean).join(' · ')}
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
  const upstream = node => node.parent || node.suggested;
  const parents = new Set(nodes.map(upstream).filter(Boolean));
  const selected = lookup.get(id);
  const children = nodes
    .filter((n) =>
      query
        ? (n.name + ' ' + n.ip).toLowerCase().includes(query.toLowerCase())
        : selected
          ? upstream(n) === id
          : !lookup.has(upstream(n))
    )
    .sort((a, b) => Number(parents.has(b.id)) - Number(parents.has(a.id)) ||
      Number(b.status==='offline')-Number(a.status==='offline'));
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
          <button onClick={() => focus(upstream(selected))}>
            <ChevronUp size={16} />
            {lookup.get(upstream(selected))?.name || l('כל הרשת', 'Network')}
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
            {selected ? selected.ip : l('קשר מדווח מוצג כהצעה עד לאישור','Reported links are suggestions until confirmed')}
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
              <small><bdi>{d.ip}</bdi>{d.port && ' · '+l('פורט ','Port ')+d.port}</small>
              {d.suggested && <small>{l('קשר מדווח','Reported link')}</small>}
              {d.blocked && <small>{l('גם החיבור במעלה הרשת מנותק','Upstream offline')}</small>}
              {d.recorder && <small>{l('מקליט','Recorder')} · {d.recorder.name} {d.recorder.port}</small>}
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

export function DeviceEditor({
  device,
  groups,
  l,
  busy,
  save,
  pause,
  clone,
  remove,
  trash,
  reviewed,
  recheck,
  post,
  setBusy,
  explain,
  refresh,
}) {
  const nodes = useNodes();
  const [name, setName] = useState(device.name);
  const [result, setResult] = useState(reviewed);
  const [checking, setChecking] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [scan, setScan] = useState('');
  const [revision, reload] = useState(0);
  const focus = '?focus=' + encodeURIComponent(device.id);
  useEffect(() => {
    if (!recheck && !revision) return;
    let cancelled = false;
    setChecking(true);
    setFeedback('');
    setResult(null);
    api('/engine/identity-review' + focus + '&refresh=true')
      .then(({ rows }) => {
        if (cancelled) return;
        const row = rows.find((item) => item.id === device.id);
        if (!row || row.ip !== device.ip || (row.mac && device.mac && row.mac !== device.mac)) {
          setFeedback('identity_changed');
        } else {
          setResult(row);
        }
      })
      .catch((e) => {
        if (!cancelled) setFeedback(e.message);
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });
    return () => {
      cancelled = true;
    };
  }, [recheck, revision, focus, device.id, device.ip, device.mac]);

  async function discover() {
    setBusy(true);
    setScan('checking');
    setFeedback('');
    try {
      const report = await post('/engine/discovery/video' + focus);
      setScan(report.devices.find((row) => row.id === device.id)?.state || 'empty');
      reload((n) => n + 1);
      refresh();
    } catch (e) {
      setScan('');
      setFeedback(e.message);
    } finally {
      setBusy(false);
    }
  }
  const conflict = result?.conflict || scan === 'conflict' || device.identity_changed || device.video_conflict;
  const suggestion = !conflict && (result?.candidate || result?.alternative);
  const suggestedName = !conflict && result?.reported;
  const scanStatus = {
    checking: l('מחפש ברשת המקומית…', 'Checking the local network…'),
    empty: l('אין מענה חדש מההתקן', 'No new response from this device'),
    updated: l('הושלמו פרטים', 'Details updated'),
    matched: l('התקבל מענה', 'Device responded'),
    review: l('נדרש אימות כתובת', 'Verify address'),
  }[scan];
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
    for (const key of ['name', 'ip', 'location', 'icon', 'parent','notes','labels']) {
      if (data.has(key) && data.get(key).trim() !== (device[key] || '')) changes[key] = data.get(key).trim();
    }
    for (const key of ['manufacturer', 'model']) {
      const value = data.get(key).trim();
      if (value !== (device.manual_identity?.[key] || '')) changes[key] = value;
    }
    if (data.has('pinned') !== Boolean(device.pinned)) changes.pinned = data.has('pinned');
    if (data.has('critical') !== Boolean(device.critical)) changes.critical = data.has('critical');
    if (destination !== initial || category === ':restore:') changes.category = destination;
    if (!busy && (category !== ':new:' || destination)) save(changes);
  }
  const missingParent = device.parent && !nodes?.some?.((n) => n.id === device.parent);
  return (
    <>
      <form className="z-editor" onSubmit={submit}>
        {(recheck || reviewed) && (
          <div className="z-recheck">
            <div className="z-copy" role="status">
              <strong dir="auto">
                {checking
                  ? l('בודק את המלאי…', 'Checking inventory…')
                  : feedback
                    ? explain(feedback)
                    : conflict
                      ? l('סתירה בזיהוי · בדקו את הפרטים ידנית', 'Identity conflict · verify manually')
                      : [result?.manufacturer || result?.vendor, result?.model, result?.source, confidenceLabel(result?.confidence,l)]
                          .filter(Boolean)
                          .join(' · ') || l('לא נמצא זיהוי ודאי', 'No confirmed identity')}
              </strong>
              <small>
                {scanStatus ||
                  (result?.estimated && suggestion
                    ? l('הצעה לפי יצרן בלבד · יש לאמת את הסוג', 'Vendor estimate · verify the type')
                    : l('אפשר לערוך את הפרטים ידנית', 'You can edit the details manually'))}
              </small>
            </div>
            {suggestedName && suggestedName !== name && (
              <button type="button" onClick={() => setName(suggestedName)}>
                {l('שם מדווח', 'Reported name')} · <bdi>{suggestedName}</bdi>
              </button>
            )}
            {suggestion && category !== suggestion && (
              <button type="button" onClick={() => choose(suggestion)}>
                {l('שימוש בהצעה', 'Use suggestion')} · {suggestion}
              </button>
            )}
            <button type="button" disabled={busy || checking} onClick={discover}>
              {l('גילוי ברשת', 'Discover on LAN')} · <bdi>ONVIF / SADP</bdi>
            </button>
          </div>
        )}
        <div className="z-editor-fields">
          <label>
            {l('שם', 'Name')}
            <input
              name="name"
              dir="auto"
              required
              maxLength={128}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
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
          {['manufacturer', 'model'].map((key) => (
            <label key={key}>
              {key === 'manufacturer' ? l('יצרן', 'Manufacturer') : l('דגם', 'Model')}
              <input
                name={key}
                dir="auto"
                maxLength={128}
                defaultValue={device.manual_identity?.[key] || ''}
                placeholder={
                  (!device.manual_identity?.[key] && (result?.[key] || device[key])) || l('אוטומטי', 'Automatic')
                }
              />
            </label>
          ))}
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
          <div className="z-extra-fields">
            <label className="z-checkbox">
              <input type="checkbox" name="critical" defaultChecked={device.critical} />
              {l('התקן קריטי', 'Critical device')}
            </label>
            <label className="z-checkbox">
              <input type="checkbox" name="pinned" defaultChecked={device.pinned} />
              {l('נעיצה','Pin to top')}
            </label>
            <input name="labels" maxLength={255} defaultValue={device.labels || ''} aria-label={l('תגיות','Tags')} placeholder={l('תגיות מופרדות בפסיק','Tags, comma-separated')}/>
            <input name="notes" maxLength={255} defaultValue={device.notes || ''} aria-label={l('הערות','Notes')} placeholder={l('הערות','Notes')}/>
          </div>
        </div>
        <DeviceIconPicker {...{ device, l }} group={destination} />
        <div className="z-between z-save-row">
          <button className="z-primary" disabled={busy || (category === ':new:' && !destination)}>
            {l('שמירה', 'Save')}
          </button>
          <button type="button" disabled={busy} onClick={clone}>{l('הוספת התקן דומה','Add similar device')}</button>
          <button type="button" disabled={busy} onClick={pause}>
            {device.paused ? l('חדש ניטור', 'Resume monitoring') : l('השהה ניטור', 'Pause monitoring')}
          </button>
        </div>
      </form>
      <RemoveDevice {...{ device, busy, l, remove, trash }} />
    </>
  );
}

export function RemoveDevice({ device, l, remove, trash, busy }) {
  const [value, setValue] = useState('');
  if (!device.managed) return null;
  return (
    <details className="z-remove">
      <summary>
        <Trash2 size={14} /> {l('מחיקת התקן', 'Delete device')}
      </summary>
      <button type="button" disabled={busy} onClick={trash}><Trash2 size={15}/>{l('העברה לסל המחזור','Move to recycle bin')}</button>
      <small>{l('שחזור דרך הגדרות ← קטגוריות וסל מחזור','Restore in Setup → Categories and bin')}</small>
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

function SnmpCredentials({l, existing = false, replace = false}) {
  const [protocol, setProtocol] = useState('3');
  if (existing) return <small>{l('ייעשה שימוש בממשק SNMP שכבר הוגדר ב־Zabbix.', 'Uses the existing Zabbix SNMP interface.')}</small>;
  return <>
    <label>
      {replace ? l('גרסת SNMP','SNMP version') : l('לממשק חדש בלבד', 'New interfaces only')}
      <select name="version" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
        <option value="3">SNMPv3 · SHA-256 / AES-128</option>
        <option value="alta">Alta Labs · SNMPv3 · SHA-1 / AES-128</option>
        <option value="2">SNMPv2c</option>
      </select>
    </label>
    {protocol !== '2' ? <>
      <label>{l('משתמש לקריאה בלבד', 'Read-only user')}<input name="username" autoComplete="off" maxLength="64"/></label>
      {protocol === 'alta' ? <label>
        {l('סיסמת SNMPv3 של Alta', 'Alta SNMPv3 password')}
        <input type="password" name="auth" autoComplete="new-password" minLength="8" maxLength="128"/>
      </label> : <div className="z-pair">
        <label>{l('סיסמת אימות', 'Authentication passphrase')}<input type="password" name="auth" autoComplete="new-password" maxLength="128"/></label>
        <label>{l('סיסמת הצפנה', 'Privacy passphrase')}<input type="password" name="privacy" autoComplete="new-password" maxLength="128"/></label>
      </div>}
    </> : <label>
      {replace ? l('קהילה לקריאה בלבד','Read-only community') :
        l('קהילה לקריאה בלבד לממשק SNMPv2c חדש', 'Read-only community for a new SNMPv2c interface')}
      <input name="community" type="password" autoComplete="new-password" maxLength="128" />
    </label>}
  </>;
}

function credentials(form) {
  if (!form.has('version')) return {};
  if (form.get('version') === 'alta') {
    return {version:3, snmp_profile:'alta', username:form.get('username'), auth:form.get('auth')};
  }
  return {version:Number(form.get('version')), community:form.get('community'), username:form.get('username'),
          auth:form.get('auth'), privacy:form.get('privacy')};
}

export function BulkEditor({ groups, group, l, post, refresh, close, busy, setBusy, explain, initialIds }) {
  const nodes = useNodes();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState(initialIds ? '*' : (group ?? '*'));
  const [ids, setIds] = useState(initialIds || []);
  const [field, setField] = useState('group');
  const [value, setValue] = useState('');
  const [count, setCount] = useState(0);
  const [failed, setFailed] = useState({});
  const [page, setPage] = useState(1);
  if (!nodes)
    return <p>{nodes === false ? l('טעינת ההתקנים נכשלה', 'Could not load inventory') : l('טוען…', 'Loading…')}</p>;
  const matched = nodes.filter(
    (d) =>
      (!initialIds || initialIds.includes(d.id)) &&
      (filter === '*' || (d.groups.length ? d.groups : ['']).includes(filter)) &&
      (d.name + ' ' + d.ip).toLowerCase().includes(query.toLowerCase())
  );
  const visible = matched.slice((page - 1) * 20, page * 20);
  const all = visible.length > 0 && visible.every((d) => ids.includes(d.id));
  const names = new Map(nodes.map((n) => [n.id, n.name]));
  const network = field === 'network';
  const ready = ids.length > 0 && (network || value.trim());
  async function apply(e) {
    e.preventDefault();
    if (!ready || busy) return;
    const snmp = network ? credentials(new FormData(e.currentTarget)) : null;
    setBusy(true);
    setFailed({});
    const errors = {},
      success = [];
    try {
      for (const id of ids) {
        try {
          if (network) {
            const node = nodes.find(n => n.id === id);
            if (!node?.managed) throw new Error('external_host');
            await post('/engine/hosts/' + id + '/metrics', {network:true, expected_ip:node.ip, ...snmp});
          } else await post('/engine/hosts/' + id + '/update', {
            [field === 'group' ? 'category' : field]: ['critical', 'paused','pinned'].includes(field)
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
          <option value="manufacturer">{l('יצרן', 'Manufacturer')}</option>
          <option value="model">{l('דגם', 'Model')}</option>
          <option value="labels">{l('תגיות','Tags')}</option>
          <option value="location">{l('מיקום', 'Location')}</option>
          <option value="critical">{l('חשיבות קריטית', 'Critical priority')}</option>
          <option value="pinned">{l('נעיצה','Pin to top')}</option>
          <option value="paused">{l('השהיית ניטור', 'Pause monitoring')}</option>
          <option value="network">{l('ניטור מקומי', 'Local monitoring')} · Aruba / Alta Labs</option>
        </select>
        {network ? <small>{l('בחרו רק מתגים ונקודות גישה עם אותם פרטי קריאה. ממשקי SNMP קיימים יישמרו.',
          'Select only switches and APs sharing read credentials. Existing SNMP interfaces are kept.')}</small> :
        ['paused', 'critical','pinned'].includes(field) ? (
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
      {network && (!count || ids.length > 0) && <SnmpCredentials l={l}/>}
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
        <button className="z-primary" disabled={busy || !ready}>
          {l('עדכון התקנים', 'Update devices')} ({ids.length})
        </button>
      )}
    </form>
  );
}

export function Telemetry({ device, l, admin, stale, post, explain }) {
  const [metrics, setMetrics] = useState(null);
  const [network, setNetwork] = useState(null);
  const [setup, setSetup] = useState(false);
  const [replace, changeCredentials] = useState(false);
  const [networkError, fail] = useState('');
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
          if (!gone) {
            setMetrics(r.metrics || []);
            setNetwork(r.network || null);
          }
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
    video_ok: l('וידאו פעיל (1 או 0)', 'Video available (1 or 0)'),
    recording_age: l('גיל ההקלטה בשניות','Recording age in seconds'),
    video_quality: l('איכות וידאו באחוזים','Video quality %'),
    frozen: l('תמונה קפואה (1 או 0)','Frozen video (1 or 0)'),
    disk_ok: l('דיסק תקין (1 או 0)','Healthy disk (1 or 0)'),
    fps: l('תמונות לשנייה', 'Frames per second'),
    retention: l('ימי הקלטה', 'Days recorded'),
    channels_down: l('ערוצים למטה', 'Channels down'),
    jitter: l('שונות השהיה במ״ש', 'Jitter ms'),
  };
  const canSetup = admin && device.managed && !stale;
  const enabled = network && network.state !== 'disabled';
  const known = device.network_vendor;
  const state = {
    pending: l('ממתין לדיווח ראשון. האיסוף מתבצע מדי דקה.', 'Waiting for the first reading. Polling runs every minute.'),
    unavailable: l('אין נתוני SNMP עדכניים. בדקו תמיכה בדגם, הרשאות וגישה מהרשת המקומית.',
      'No fresh SNMP readings. Check model support, permissions and LAN connectivity.'),
    receiving: l('דיווח מקומי אחרון', 'Last local reading'),
    disabled: l('הניטור האוטומטי כבוי', 'Automatic monitoring is off'),
  };
  if (stale || (!metrics?.length && !canSetup)) return null;
  return (
    <div className="z-stack">
      {canSetup && !device.local_host && <div className="z-stack z-network-setup">
        <div className="z-between">
          <strong>{l('ניטור מקומי', 'Local monitoring')} · <bdi>{known || 'Aruba / Alta Labs'}</bdi></strong>
          <button type="button" aria-expanded={setup} disabled={saving || !metrics}
            onClick={()=>{setSetup(!setup);changeCredentials(false);fail('');}}>
            {setup ? l('ביטול','Cancel') : enabled ? l('ניהול','Manage') : l('הגדרת ניטור','Set up monitoring')}
          </button>
        </div>
        {network && metrics && <small role="status">{state[network.state]}
          {network.stamp > 0 && <> · <bdi>{new Date(network.stamp*1000).toLocaleString()}</bdi></>}
        </small>}
        {!enabled && device.device_type==='wifi' && <small>
          {l('אם נקודת הגישה אינה תומכת ב־SNMP, בדקו זמינות וקשרו אותה לפורט של המתג.',
            'For an AP without SNMP, monitor availability and link it to its switch port.')}
        </small>}
        {!enabled && device.aruba_family==='Instant On' && device.device_type==='switch' && <small>
          {l('הניטור קורא מהמתג ברשת המקומית. בניהול ענן בדקו תמיכת SNMP לקריאה בלבד בדגם ובקושחה, בלי להחליף מצב ניהול.',
             'Polling stays on the LAN. For cloud management, verify read-only SNMP support on this model and firmware without changing management mode.')}
        </small>}
        {setup && <form onSubmit={async e=>{
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          setSaving(true);
          fail('');
          try {
            await post('/engine/hosts/'+device.id+'/metrics', {network:replace || !enabled, expected_ip:device.ip,
              ...(replace ? {replace_credentials:true} : {}), ...credentials(form)});
            setNetwork({state:enabled && !replace?'disabled':'pending'});
            setSetup(false);
            setReload(n=>n+1);
          } catch (err) {
            fail(err.message);
          } finally {
            setSaving(false);
          }
        }}>
          {enabled && network.owns_interface && <label className="z-checkbox">
            <input type="checkbox" checked={replace} disabled={saving} onChange={e=>{changeCredentials(e.target.checked);fail('');}}/>
            {l('עדכון פרטי הגישה ל־SNMP','Update SNMP credentials')}
          </label>}
          {replace ? <SnmpCredentials l={l} replace/> : enabled ? <small>{l('הפסקת האיסוף האוטומטי תשאיר את בדיקות הזמינות ואת המדדים הידניים פעילים.',
            'Stopping automatic collection keeps ping and manual metrics active.')}</small> : <>
            <small>{l('זיהוי דגם ואיסוף אוטומטי דרך SNMP לקריאה בלבד. פורטים, PoE ורדיו יוצגו לפי תמיכת הציוד.',
              'Identify the model and collect supported port, PoE and radio readings via read-only SNMP.')}</small>
            <SnmpCredentials l={l} existing={device.snmp_interface || !!network}/>
          </>}
          {networkError && <p className="z-form-error" role="alert">{explain(networkError)}</p>}
          <button disabled={saving || !metrics || ((!enabled || replace) && (device.identity_changed || device.video_conflict))}>
            {replace ? l('שמירת פרטי גישה','Save credentials') : enabled ?
              l('הפסקת איסוף אוטומטי','Stop automatic collection') : l('הפעלת ניטור אוטומטי','Enable automatic monitoring')}
          </button>
        </form>}
      </div>}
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
                    ...credentials(form),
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
              <SnmpCredentials l={l} existing={device.snmp_interface}/>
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
