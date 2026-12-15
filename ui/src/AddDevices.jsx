import { useEffect, useRef, useState } from 'react';
import { Check, CircleCheck, Info, Keyboard, Plus, Radar, RefreshCw } from 'lucide-react';
import { api } from './api';
import { IconChoice } from './EquipmentArt';
import { download, inventoryCsv, csvTable } from './inventoryFiles';
import { Hardware, IdentityFacts, Pager, Switcher } from './NetworkViews';

function useAddressIdentity(ip) {
  const [result, setResult] = useState(null);
  useEffect(() => {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !ip.includes(':')) return;
    let current = true;
    const timer = setTimeout(() => {
      api('/engine/identity?ip=' + encodeURIComponent(ip))
        .then((value) => {
          if (current) setResult(value);
        })
        .catch(() => {
          if (current) setResult(null);
        });
    }, 300);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [ip]);
  return result?.ip === ip ? result : null;
}

function DiscoveryPicker({
  l,
  time,
  explain,
  configure,
  review,
  selected,
  setSelected,
  video,
  openDevice,
  manual,
  post,
  setBusy,
  refreshInventory,
}) {
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [reload, setReload] = useState(0);
  const [details, setDetails] = useState('');
  const size = video ? 4 : 6;
  const [known, showKnown] = useState(false);
  const [scan, setScan] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const [knownPage, setKnownPage] = useState(1);
  async function discover() {
    if (scanning) return;
    setScanning(true);
    setBusy(true);
    setScanError('');
    try {
      const report = await post('/engine/discovery/video');
      setScan(report);
      setKnownPage(1);
      showKnown(!report.new && report.devices.length > 0);
      setSelected([]);
      setSearch('');
      setReload((n) => n + 1);
      refreshInventory();
    } catch (e) {
      setScanError(e.message);
    } finally {
      setScanning(false);
      setBusy(false);
    }
  }
  const knownRows = scan ? scan.devices.filter((row) => row.state !== 'new') : result?.video_monitored || [];
  const recent = scan ? new Set(scan.devices.filter((row) => row.state === 'new').map((row) => row.ip)) : null;
  const candidates = (result?.devices || []).filter((d) => !recent || recent.has(d.ip));
  const states = {
    updated: l('הושלמו פרטים', 'Updated'),
    matched: l('מזוהה', 'Matched'),
    review: l('נדרש אימות כתובת', 'Verify address'),
    conflict: l('סתירה בזיהוי', 'Identity conflict'),
  };

  useEffect(() => {
    let cancelled = false;
    let timer;
    setError('');
    setResult(null);
    setPage(1);
    const refresh = () =>
      api('/engine/discovery' + (video ? '?video=true' : ''))
        .then((data) => {
          if (cancelled) return;
          if (video) data = { ...data, devices: data.devices.filter((d) => d.video_protocol && !d.video_conflict) };
          const pending = new Map(data.devices.map((d) => [d.ip, d]));
          setSelected((previous) =>
            previous.filter((d) => {
              const latest = pending.get(d.ip);
              return (
                latest &&
                d.mac === latest.mac &&
                (!d.video_protocol ||
                  (!latest.video_conflict && latest.model === d.model && latest.device_type === d.device_type))
              );
            })
          );
          setError('');
          setResult(data);
          setPage((n) => Math.min(n, Math.max(1, Math.ceil(data.devices.length / size))));
        })
        .catch((e) => {
          if (!cancelled) setError(e.message);
        })
        .finally(() => {
          if (!cancelled) timer = setTimeout(refresh, 15000);
        });
    refresh();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [reload, setSelected, video, size]);

  const query = search.trim().toLowerCase();
  const matching = candidates.filter((d) =>
    [
      d.name,
      d.reported_name,
      d.local_host && 'HAOS',
      d.machine,
      d.hostname,
      d.manufacturer,
      d.model,
      d.ip,
      d.vendor,
      d.mac,
      d.device_type,
      d.suggested_group,
      d.video_protocol,
    ]
      .join(' ')
      .toLowerCase()
      .includes(query)
  );
  const visible = matching.slice((page - 1) * size, page * size);
  const picked = new Set(selected.map((d) => d.ip));
  const all = visible.length > 0 && visible.every((d) => picked.has(d.ip));
  const allMatching = matching.length > 0 && matching.every((d) => picked.has(d.ip));
  function toggle(rows, checked) {
    const ips = new Set(rows.map((d) => d.ip));
    const others = selected.filter((d) => !ips.has(d.ip));
    setSelected(
      checked
        ? [
            ...others,
            ...rows.map((d) => ({
              ...d,
              name: d.suggested_name || d.hostname || (d.name === d.ip ? '' : d.name) || '',
            })),
          ]
        : others
    );
  }

  return (
    <fieldset className="z-picker" disabled={scanning}>
      <div className="z-between">
        {video && (
          <button className="z-primary z-discover" onClick={discover}>
            <Radar size={17} />
            {scanning ? l('מחפש…', 'Searching…') : l('גילוי פעיל', 'Active discovery')}
          </button>
        )}
        <strong role="status">
          {video && scanning
            ? l('ממתין לתשובות מהציוד…', 'Waiting for device replies…')
            : scan
              ? l(
                  `נמצאו ${scan.devices.length} · חדשים ${scan.new} · עודכנו ${scan.updated} · ללא שינוי ${scan.matched} · לבדיקה ${scan.review}`,
                  `Found ${scan.devices.length} · New ${scan.new} · Updated ${scan.updated} · Unchanged ${scan.matched} · Review ${scan.review}`
                )
              : result
                ? l(`${result.devices.length} התקנים ממתינים`, `${result.devices.length} awaiting approval`)
                : l('תוצאות הגילוי', 'Discovery results')}
        </strong>
        {scan && (
          <button
            className="z-all-video"
            onClick={() => {
              setScan(null);
              showKnown(false);
              setSelected([]);
              setPage(1);
              setSearch('');
            }}
          >
            {l('כל הדיווחים', 'All reports')}
          </button>
        )}
        {!scan && (
          <button
            aria-label={l('רענון תוצאות', 'Refresh results')}
            disabled={!result && !error}
            onClick={() => setReload((n) => n + 1)}
          >
            <RefreshCw size={16} />
          </button>
        )}
      </div>
      {scanError && (
        <small role="alert" className="z-form-error">
          {explain(scanError)}
        </small>
      )}
      {error && (
        <p role="alert" className="z-form-error">
          {explain(error)}
        </p>
      )}
      {!result && !error && <p role="status">{l('טוען התקנים…', 'Loading devices…')}</p>}
      {video && result && (
        <div className="z-video-status">
          {['ONVIF', 'SADP'].map((protocol) => {
            const state = result.video_listeners?.[protocol];
            return (
              <div className="z-copy" key={protocol}>
                <strong>{protocol}</strong>
                <small>
                  {scan ? (
                    !scan.sent[protocol] ? (
                      l('שליחה לא זמינה', 'Send unavailable')
                    ) : (
                      l('ענו בגילוי', 'Replies') +
                      ' · ' +
                      scan.devices.filter((d) => d.protocol.includes(protocol)).length
                    )
                  ) : (
                    <>
                      {!state?.listening
                        ? l('האזנה לא זמינה', 'Listener unavailable')
                        : l('האזנה פעילה', 'Listening')}{' '}
                      · {state?.count || 0} {l('דיווחים לפי כתובת', 'reporting addresses')}
                    </>
                  )}
                </small>
              </div>
            );
          })}
          <small>
            {scan
              ? l(
                  'פרטים נשמרים רק בהתאמת MAC ייחודית. ≈ יצרן משוער.',
                  'Only unique MAC matches are saved. ≈ Inferred manufacturer.'
                )
              : l(
                  'גילוי פעיל מבקש דיווח מקומי ומשלים פרטים חסרים בהתקנים מנוטרים. הרשימה כוללת דיווחים מחצי השעה האחרונה.',
                  'Active discovery requests local replies and fills missing inventory fields. The list covers the last 30 minutes.'
                )}
          </small>
          {knownRows.length > 0 && (
            <button
              onClick={() => {
                showKnown(!known);
                setKnownPage(1);
              }}
            >
              {known
                ? l('חזרה להתקנים חדשים', 'Back to new devices')
                : (scan
                    ? l('מנוטרים ולבדיקה', 'Monitored and review')
                    : l('כתובות שכבר מנוטרות', 'Monitored addresses')) +
                  ' · ' +
                  knownRows.length}
            </button>
          )}
        </div>
      )}
      {video && known && (
        <>
          <div className="z-candidates z-known-video">
            {knownRows.slice((knownPage - 1) * size, knownPage * size).map((d) => (
              <button key={d.ip} disabled={!d.id} onClick={() => openDevice({ groups: [], ...d }, 'identity')}>
                <span className="z-copy">
                  <strong>
                    <bdi>{d.name || d.ip}</bdi> · {states[d.state] || d.protocol}
                  </strong>
                  <small dir="ltr">
                    {[
                      d.ip,
                      d.model,
                      d.manufacturer && (d.inferred_maker ? '≈ ' : '') + d.manufacturer,
                      d.state && d.protocol,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </small>
                  {d.conflict && <small>{l('סתירה בזיהוי', 'Identity conflict')}</small>}
                </span>
              </button>
            ))}
            {!knownRows.length && (
              <button onClick={() => showKnown(false)}>{l('חזרה להתקנים חדשים', 'Back to new devices')}</button>
            )}
          </div>
          <Pager page={knownPage} size={size} total={knownRows.length} onChange={setKnownPage} l={l} />
        </>
      )}
      {!video && result?.video_listeners && (
        <details>
          <summary>
            {Object.entries(result.video_listeners)
              .map(([key, state]) => key + ' · ' + (state.listening ? state.count : l('לא זמין', 'Unavailable')))
              .join('  /  ')}
          </summary>
          <small>
            {l(
              'האזנה מקומית בלבד. המספרים כוללים גם ציוד מנוטר שדיווח ב־30 הדקות האחרונות. ציוד שלא משדר לרשת עשוי לא להופיע. הרשימה מתעדכנת כל 15 שניות.',
              'Local listening only. Counts include monitored devices heard in the last 30 minutes. Silent devices may be absent. Refreshes every 15 seconds.'
            )}
          </small>
        </details>
      )}
      {result?.network_discovery_unavailable && (
        <small role="alert">{l('גילוי Zabbix אינו זמין', 'Zabbix discovery unavailable')}</small>
      )}
      {result?.truncated && <p>{l('המנוע החזיר רשימה חלקית.', 'The engine returned a partial list.')}</p>}
      {!known && result && candidates.length === 0 && (
        <div className="z-added">
          <Hardware name={video ? 'camera' : 'wifi'} />
          <h3>
            {scan && !scan.devices.length
              ? l('לא התקבלו תשובות לגילוי', 'No discovery replies')
              : l('אין התקנים חדשים כרגע', 'No new devices yet')}
          </h3>
          {scan && !scan.devices.length && (
            <small>
              {l(
                'בדקו שהציוד מחובר לאותה רשת מקומית ושהגילוי מופעל בו.',
                'Check that the equipment is on the same LAN and discovery is enabled.'
              )}
            </small>
          )}
          {video ? (
            <button className="z-primary" onClick={manual}>
              {l('הוספה ידנית לפי IP', 'Add manually by IP')}
            </button>
          ) : (
            <button onClick={configure}>{l('הגדרות גילוי', 'Discovery settings')}</button>
          )}
        </div>
      )}
      {!known && candidates.length > 0 && (
        <>
          <input
            type="search"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder={l('שם, כתובת או יצרן', 'Name, address or vendor')}
            aria-label={l('חיפוש התקנים שהתגלו', 'Search discovered devices')}
          />
          <div className="z-between">
            <label className="z-checkbox">
              <input
                type="checkbox"
                checked={all}
                disabled={!visible.length}
                onChange={(e) => toggle(visible, e.target.checked)}
              />
              {l('כל ההתקנים בעמוד', 'Select page')}
            </label>
            <Pager {...{ page, size, l }} total={matching.length} onChange={setPage} />
          </div>
          <div className="z-candidates" key={page + ':' + search}>
            {!visible.length && <p>{l('לא נמצאו התאמות', 'No matches')}</p>}
            {visible.map((d) => (
              <div className="z-discovered" key={d.ip}>
                <label>
                  <input type="checkbox" checked={picked.has(d.ip)} onChange={(e) => toggle([d], e.target.checked)} />
                  <Hardware device={d} />
                  <span>
                    <strong dir="auto">{d.suggested_name || d.name || d.ip}</strong>
                    <small dir="ltr">
                      {[
                        (d.suggested_name || d.name !== d.ip) && d.ip,
                        d.manufacturer_inferred ? d.manufacturer + ' ≈' : d.manufacturer || (!d.model && d.vendor),
                        d.model,
                        d.video_protocol,
                        (d.video_protocol || d.local_host) && d.suggested_group,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </small>
                  </span>
                </label>
                <button
                  aria-label={l('פרטי זיהוי', 'Identification') + ' ' + d.ip}
                  aria-expanded={details === d.ip}
                  onClick={() => setDetails(details === d.ip ? '' : d.ip)}
                >
                  <Info size={17} />
                </button>
                <span className="z-discovery-identity" hidden={details !== d.ip}>
                  <IdentityFacts device={d} l={l} />
                  <small dir="ltr">MAC: {d.mac || '—'}</small>
                  <small>
                    {l('יצרן כרטיס הרשת', 'Network adapter vendor')}: {d.vendor || l('לא ידוע', 'Unknown')}
                  </small>
                  <small>
                    {d.video_protocol
                      ? l('סוג לפי דיווח הציוד', 'Type from equipment report')
                      : l('סוג משוער לפי השם', 'Type inferred from name')}
                    : {d.device_type || l('לא ידוע', 'Unknown')}
                  </small>
                  <small>
                    {l('נראה לאחרונה', 'Last seen')}: {time(d.last_seen)}
                  </small>
                  {!d.mac && (
                    <small>
                      {l(
                        'כתובת MAC חסרה. ייתכן שההתקן מעבר לנתב.',
                        'MAC unavailable. The device may be behind a router.'
                      )}
                    </small>
                  )}
                </span>
              </div>
            ))}
          </div>
          {matching.length > size && (
            <button onClick={() => toggle(matching, !allMatching)}>
              {allMatching
                ? l('ביטול בחירת כל התוצאות', 'Deselect all matches')
                : l('בחירת כל התוצאות', 'Select all matches')}{' '}
              ({matching.length})
            </button>
          )}
          <button className="z-primary" disabled={!selected.length} onClick={review}>
            {selected.length
              ? l(`המשך (${selected.length})`, `Continue (${selected.length})`)
              : l('בחר התקנים לניטור', 'Select devices to monitor')}
          </button>
        </>
      )}
    </fieldset>
  );
}

export default function AddDevices({
  l,
  group,
  groups,
  source,
  template,
  post,
  refresh,
  openDevice,
  showInventory,
  busy,
  setBusy,
  explain,
  time,
  configure,
}) {
  const [mode, setMode] = useState(source);
  const [fromPicker, setPicker] = useState('discovery');
  const [csv, setCsv] = useState(null);
  const [csvError, setCsvError] = useState('');
  const [keep, setKeep] = useState(true);
  const [policy,setPolicy] = useState('add');
  const [reviewPage,setReviewPage] = useState(1);
  const [manual, setManual] = useState({ ip: '', name: '', icon:template?.icon || '',
    manufacturer:template?.manual_identity?.manufacturer || '', model:template?.manual_identity?.model || '' });
  const preview = useAddressIdentity(mode === 'manual' ? manual.ip.trim() : '');
  const [selected, setSelected] = useState([]);
  const [category, setCategory] = useState(template?.groups?.[0] || (group && group !== 'HOMEii' ? group : ':auto:'));
  const [custom, setCustom] = useState('');
  const [location, setLocation] = useState(template?.location || '');
  const [critical, setCritical] = useState(!!template?.critical);
  const [progress, setProgress] = useState(0);
  const [completed, setCompleted] = useState([]);
  const [done, setDone] = useState(false);
  const [failures, setFailures] = useState({});
  const [stop, setStop] = useState(false);
  const cancel = useRef(false);
  useEffect(
    () => () => {
      cancel.current = true;
    },
    []
  );

  const categories = [...new Set([template?.groups?.[0], group, ...groups.map((g) => g.name), 'HOMEii'].filter(Boolean))];
  const target = category || custom.trim();
  const destination = (row) => (category === ':auto:' ? row?.suggested_group || 'HOMEii' : target);
  const imported = mode === 'imported';
  const review = mode === 'review' || imported;
  const rows = review ? selected : [manual];
  const updating = imported && rows.some(r=>r.expected);
  const updatesOnly = updating && rows.every(r=>r.expected);
  const currentPage = Math.min(reviewPage, Math.max(1,Math.ceil(rows.length/4)));
  const importedRows = csv ? [
    ...(policy==='add'?[]:csv.updates||[]),
    ...(policy==='update'?[]:csv.rows),
  ] : [];
  function reviewFile() {
    setSelected(importedRows.map(row=>({...row,name:row.name||row.suggested_name||''})));
    setReviewPage(1);
    setKeep(true);
    changeMode('imported');
  }
  function changeMode(next) {
    if (next === 'video' || next === 'discovery') setSelected([]);
    if (next === 'csv' || (['video', 'discovery'].includes(next) && csv)) {
      setSelected([]);
      setCsv(null);
      setCsvError('');
    }
    if (next === 'manual') setCompleted([]);
    setFailures({});
    setMode(next);
  }
  async function submit(event) {
    event.preventDefault();
    if (busy || (!target && !updatesOnly) || !rows.length || rows.some((d) => !d.ip.trim())) return;
    setBusy(true);
    cancel.current = false;
    setStop(false);
    setProgress(0);
    setFailures({});
    const errors = {},
      added = [];
    try {
      // Use the existing per-device checks and permissions. Never retry successful rows.
      for (const row of rows) {
        if (cancel.current) break;
        const ip = row.ip.trim();
        const identity = review ? row : preview;
        try {
          const groupName = imported && keep && row.group ? row.group : destination(identity);
          if(imported && row.expected) {
            await post('/engine/hosts/'+row.id+'/update',{expected:row.expected,import_match:true,...row.changes});
            added.push({id:row.id,ip,name:row.name,groups:row.changes.category?[row.changes.category]:row.expected.groups,updated:true});
            setProgress(n=>n+1);
            continue;
          }
          const saved = await post('/engine/hosts', {
            ip,
            name: row.name.trim(),
            ...(!review ? Object.fromEntries(['icon','manufacturer','model','notes','pinned']
              .filter(key=>manual[key]).map(key=>[key,manual[key]])) : imported && keep ? row.labels : {}),
            ...(imported && row.labels?.paused ? {paused:true} : {}),
            ...(identity?.mac ? { observed_mac: identity.mac } : {}),
            ...(identity?.video_protocol
              ? {
                  expected_video: {
                    model: identity.model || '',
                    manufacturer: identity.manufacturer || '',
                    device_type: identity.device_type || '',
                  },
                }
              : {}),
            group: !review && category === ':auto:' && !preview ? '' : groupName,
            location: imported && keep ? row.location : location.trim(),
            critical: imported && keep ? row.critical : critical,
          });
          added.push({ ip, groups: [groupName], ...saved });
        } catch (e) {
          errors[row.ip] = e.message || 'unknown';
          if (
            e.status === 401 ||
            e.status === 403 ||
            !['duplicate_address', 'duplicate_device_name', 'invalid_ip', 'engine_request_rejected', 'identity_changed', 'host_not_found'].includes(e.message)
          )
            break;
        }
        setProgress((n) => n + 1);
      }
      setFailures(errors);
      if (added.length) {
        const saved = new Set(added.map((d) => d.ip));
        setSelected((previous) => previous.filter((d) => !saved.has(d.ip)));
        setCompleted((previous) => [...previous, ...added]);
        refresh();
        if (added.length === rows.length) setDone(true);
      }
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    const first = completed[0];
    const single = completed.length === 1;
    const updated = completed.filter(item=>item.updated).length;
    const commonGroup = completed.every((d) => d.groups.includes(first.groups[0])) ? first.groups[0] : null;
    return (
      <div className="z-added" role="status">
        <CircleCheck size={40} />
        <h2>
          {updated ? l('עודכנו '+updated+' · נוספו '+(completed.length-updated),updated+' updated · '+(completed.length-updated)+' added') : single
            ? l('ההתקן נוסף לניטור', 'Device added')
            : l(`נוספו ${completed.length} התקנים לניטור`, `${completed.length} devices added`)}
        </h2>
        {single && <strong dir="auto">{first.name || first.ip}</strong>}
        {!updated && <p>{l('ממתינים למדידה הראשונה', 'Waiting for the first measurement')}</p>}
        <div className="z-between">
          <button
            className="z-primary"
            onClick={() => (single && first.id ? openDevice(first) : showInventory(commonGroup))}
          >
            {single && first.id
              ? l('פתיחת כרטיס ההתקן', 'Open device')
              : commonGroup
                ? l('הצגת הקטגוריה', 'View category')
                : l('כל ההתקנים', 'All devices')}
          </button>
          <button
            onClick={() => {
              setCompleted([]);
              setManual({ ip: '', name: '' });
              setCritical(false);
              setLocation('');
              setDone(false);
              changeMode(imported ? 'csv' : review ? 'discovery' : 'manual');
            }}
          >
            <Plus size={16} />
            {l('הוספה נוספת', 'Add another')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
      {!review && (!busy || mode === 'video') && (
        <Switcher
          label={l('שיטת הוספה', 'Add method')}
          value={mode}
          onChange={(next) => {
            if (!busy) changeMode(next);
          }}
          items={[
            ['manual', l('הוספה ידנית', 'Manual'), Keyboard],
            ['discovery', l('התגלו ברשת', 'Discovered'), Radar],
            ['video', 'ONVIF / SADP'],
            ['csv', l('ייבוא', 'Import')],
          ]}
        />
      )}
      {mode === 'csv' ? (
        <div className="z-stack">
          <label>
            {l('CSV מגרסה 7 או 8 · Uptime Kuma JSON · עד 500 התקנים', 'Version 7 or 8 CSV · Uptime Kuma JSON · Up to 500 devices')}
            <input
              type="file"
              accept=".csv,.json,text/csv,application/json"
              onChange={async (e) => {
                const file = e.target.files[0];
                setCsvError('');
                setSelected([]);
                setCompleted([]);
                setCsv(null);
                if (!file) return;
                const kuma = /\.json$/i.test(file.name || '');
                if (file.size > (kuma ? 2000000 : 512000)) {
                  setCsvError('invalid_csv');
                  return;
                }
                setBusy(true);
                try {
                  const result = await post('/engine/import-preview', { [kuma?'kuma':'csv']: await file.text(), ...(!kuma && {match_existing:true}) });
                  setCsv(result);
                  setPolicy(result.updates?.length?'update':'add');
                } catch (err) {
                  setCsvError(err.message);
                } finally {
                  setBusy(false);
                }
              }}
              disabled={busy}
            />
          </label>
          <div className="z-between">
            <small>{l('התאמה לפי IP. שדות ריקים נשמרים בהתקן קיים.','Match by IP. Blank fields keep existing values.')}</small>
            <button onClick={()=>download('homeii-devices.csv',csvTable([[l('שם התקן','Name'),l('כתובת IP','IP'),l('קטגוריה','Category')]]),'text/csv;charset=utf-8')}>{l('תבנית פשוטה','Simple template')}</button>
            <button onClick={()=>download('homeii-template.csv',inventoryCsv([]),'text/csv;charset=utf-8')}>{l('תבנית CSV','CSV template')}</button>
          </div>
          {csv?.summary && <small>{l('רשומות שלא נוספו','Records excluded')} · {csv.summary.monitors-csv.summary.new_devices}</small>}
          {csvError && (
            <p role="alert" className="z-form-error">
              {explain(csvError)}
            </p>
          )}
          {csv && (
            <>
              {csv.updates && <>
                <Switcher label={l('פעולת ייבוא','Import action')} value={policy} onChange={setPolicy}
                  items={[[ 'update', l('עדכון קיימים','Update existing')+' · '+csv.updates.length ],
                    ['add',l('הוספת חדשים','Add new')+' · '+csv.rows.length],
                    ['both',l('עדכון והוספה','Update and add')]]}/>
                <small>{l('בעדכון ישתנו רק השם והקטגוריה. התקנים שהתגלו וטרם מנוטרים נחשבים חדשים.','Updates change name and category only. Unmonitored discoveries count as new.')}</small>
              </>}
              <strong>
                {importedRows.length} {l('התקנים זמינים לייבוא', 'ready for import')}
                {!!csv.unchanged && <small> · {csv.unchanged} {l('ללא שינוי','unchanged')}</small>}
              </strong>
              {!!csv.rejected.length && (
                <details>
                  <summary>
                    {csv.rejected.length} {l('שורות שדולגו', 'rows skipped')}
                  </summary>
                  <div className="z-candidates">
                    {csv.rejected.map((r) => (
                      <small key={r.line}>
                        {r.line} · {explain(r.reason)}
                      </small>
                    ))}
                  </div>
                </details>
              )}
              <button className="z-primary" disabled={!importedRows.length} onClick={reviewFile}>
                {l('בדיקה לפני שמירה', 'Review import')}
              </button>
            </>
          )}
        </div>
      ) : mode === 'discovery' || mode === 'video' ? (
        <DiscoveryPicker
          key={mode}
          video={mode === 'video'}
          manual={() => changeMode('manual')}
          {...{ l, time, explain, configure, selected, setSelected, openDevice, post, setBusy }}
          refreshInventory={refresh}
          review={() => {
            setPicker(mode);
            changeMode('review');
          }}
        />
      ) : (
        <form className={review ? 'z-add' : 'z-add z-manual'} onSubmit={submit}>
          {review ? (
            <>
              <div className="z-between">
                <strong>{l(`נבחרו ${rows.length}`, `${rows.length} selected`)}</strong>
                <button type="button" disabled={busy} onClick={() => imported && completed.length ? changeMode('csv') : setMode(imported ? 'csv' : fromPicker)}>
                  {l('שינוי בחירה', 'Change selection')}
                </button>
              </div>
              {imported && <Pager page={currentPage} total={rows.length} size={4} onChange={setReviewPage} l={l}/>}
              <div className={imported?'z-import-review':'z-candidates'}>
                {(imported?rows.slice((currentPage-1)*4,currentPage*4):rows).map((d) => (
                  <div key={d.ip}>
                    {d.expected?<div className="z-copy">
                      <strong>{l('עדכון','Update')} · <bdi>{d.ip}</bdi></strong>
                      {d.changes.name && <small>{l('שם','Name')} · <bdi>{d.expected.name}</bdi> › <bdi>{d.changes.name}</bdi></small>}
                      {d.changes.category && <small>{l('קטגוריה','Category')} · <bdi>{d.expected.groups.join(', ')||'—'}</bdi> › <bdi>{d.changes.category}</bdi></small>}
                    </div>:<label className="z-review">
                      <bdi>{d.ip}</bdi>
                      <input
                        dir="auto"
                        placeholder={l('שם ההתקן', 'Device name')}
                        disabled={busy}
                        maxLength={128}
                        value={d.name}
                        onChange={(e) =>
                          setSelected(rows.map((row) => (row.ip === d.ip ? { ...row, name: e.target.value } : row)))
                        }
                      />
                    </label>}
                    {imported && d.labels?.paused && <small>{l('יתווסף במצב מושהה', 'Will start paused')}</small>}
                    {(d.manufacturer || d.model) && (
                      <small dir="auto">{[d.manufacturer, d.model].filter(Boolean).join(' · ')}</small>
                    )}
                    {!imported && <small>{destination(d)}</small>}
                    {imported && (
                      <div className="z-between">
                        <small>
                          {d.expected?(!d.expected.mac && l('התאמה לפי IP בלבד','IP-only match')): <>
                            {d.detected?l('הוספת התקן שהתגלה','Add discovery'):l('הוספה','Add')} · {keep
                            ? [d.group || destination(d), d.location, d.critical && l('קריטי', 'Critical')]
                                .filter(Boolean)
                                .join(' · ')
                            : destination(d)}</>}
                        </small>
                        <button
                          type="button"
                          disabled={busy || rows.length === 1}
                          onClick={() => setSelected(rows.filter((row) => row.ip !== d.ip))}
                        >
                          {l('דילוג', 'Skip')}
                        </button>
                      </div>
                    )}
                    {failures[d.ip] && (
                      <p role="alert" className="z-form-error">
                        {explain(failures[d.ip])}
                      </p>
                    )}
                  </div>
                ))}
              </div>
              {completed.length > 0 && (
                <small role="status">
                  {l(`נשמרו בהצלחה ${completed.length} התקנים`, `${completed.length} saved successfully`)}
                </small>
              )}
            </>
          ) : (
            <>
              <label>
                {l('כתובת IP', 'IP address')}
                <input
                  data-initial-focus
                  required
                  dir="ltr"
                  placeholder="192.168.1.24"
                  maxLength={128}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy}
                  value={manual.ip}
                  onChange={(e) => {
                    setManual({ ...manual, ip: e.target.value });
                    setFailures({});
                  }}
                />
              </label>
              {template && <small>{l('לפי הגדרות', 'Using settings from')} · <bdi>{template.name}</bdi></small>}
              {failures[manual.ip] && (
                <p className="z-form-error" role="alert">
                  {explain(failures[manual.ip])}
                  {failures[manual.ip] === 'duplicate_address' && (
                    <button type="button" onClick={() => showInventory(null, manual.ip.trim())}>
                      {l('הצג ברשימה', 'Find in inventory')}
                    </button>
                  )}
                </p>
              )}
              <label>
                {l('שם ההתקן', 'Device name')}
                <input
                  dir={manual.name ? 'auto' : undefined}
                  disabled={busy}
                  maxLength={128}
                  value={manual.name}
                  placeholder={preview?.suggested_name || l('אופציונלי', 'Optional')}
                  onChange={(e) => setManual({ ...manual, name: e.target.value })}
                />
              </label>
              {(preview?.mac || preview?.hostname) && (
                <div className="z-detected" role="status">
                  <IdentityFacts device={preview} l={l} />
                  {preview.vendor && (
                    <small>
                      {l('יצרן כרטיס הרשת', 'Network adapter vendor')} · <bdi>{preview.vendor}</bdi>
                    </small>
                  )}
                  {preview.mac && <small dir="ltr">MAC · {preview.mac}</small>}
                </div>
              )}
            </>
          )}
          {!updatesOnly && <>
          {imported && (
            <label className="z-checkbox">
              <input type="checkbox" checked={keep} disabled={busy} onChange={(e) => setKeep(e.target.checked)} />
              {l('להתקנים חדשים בלבד · שמירת הקטגוריה, המיקום והחשיבות מהקובץ', 'New devices only · Keep category, location and priority from file')}
            </label>
          )}
          <label>
            {imported && keep ? l('קטגוריה כשאין ערך בקובץ', 'Fallback category') : l('קטגוריה', 'Category')}
            <select value={category} disabled={busy} onChange={(e) => setCategory(e.target.value)}>
              <option value=":auto:">{l('אוטומטי לפי סוג התקן', 'Automatic by device type')}</option>
              {categories.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
              <option value="">{l('＋ קטגוריה חדשה', '＋ New category')}</option>
            </select>
          </label>
          {category === ':auto:' && !review && (
            <small>
              {l('קטגוריה מוצעת', 'Suggested category')} · {destination(preview)}
            </small>
          )}
          {!category && (
            <label>
              {l('שם הקטגוריה', 'Category name')}
              <input
                required
                maxLength={128}
                disabled={busy}
                value={custom}
                onChange={(e) => setCustom(e.target.value)}
              />
            </label>
          )}
          {!review && (
            <details className="z-add-extras">
              <summary>{l('אייקון, יצרן ופרטים נוספים','Icon, manufacturer and details')}</summary>
              <div className="z-pair">
                <IconChoice l={l} value={manual.icon || ''} onChange={icon=>setManual({...manual,icon})} disabled={busy}/>
                {['manufacturer','model','notes'].map(key=>(
                  <label key={key}>
                    {{manufacturer:l('יצרן','Manufacturer'),model:l('דגם','Model'),notes:l('הערות','Notes')}[key]}
                    <input disabled={busy} maxLength={key==='notes'?255:128} value={manual[key]||''}
                      placeholder={preview?.[key] || ''} onChange={e=>setManual({...manual,[key]:e.target.value})} />
                  </label>
                ))}
                <label className="z-checkbox">
                  <input type="checkbox" disabled={busy} checked={!!manual.pinned} onChange={e=>setManual({...manual,pinned:e.target.checked})}/>
                  {l('נעיצה בראש הרשימה','Pin to top')}
                </label>
              </div>
            </details>
          )}
          {!(imported && keep) && (
            <details>
              <summary>{l('מיקום וחשיבות', 'Location and priority')}</summary>
              <label>
                {l('מיקום', 'Location')}
                <input
                  disabled={busy}
                  maxLength={255}
                  value={location}
                  onChange={(e) => setLocation(e.target.value)}
                />
              </label>
              <label className="z-checkbox">
                <input
                  disabled={busy}
                  type="checkbox"
                  checked={critical}
                  onChange={(e) => setCritical(e.target.checked)}
                />
                {l('עדיפות קריטית בחדר הבקרה', 'Critical priority in the control room')}
              </label>
            </details>
          )}
          </>}
          <button className="z-primary" disabled={busy || (!target && !updatesOnly) || !rows.length || (!review && !manual.ip.trim())}>
            {busy ? (
              l(`שומר ${progress} / ${rows.length}`, `Saving ${progress} / ${rows.length}`)
            ) : (
              <>
                <Check size={17} />
                {updating?l('שמירת השינויים · '+rows.length,'Apply changes · '+rows.length):rows.length > 1
                  ? l(`התחל ניטור של ${rows.length} התקנים`, `Monitor ${rows.length} devices`)
                  : l('שמור והתחל ניטור', 'Save and monitor')}
              </>
            )}
          </button>
          {busy && rows.length > 1 && (
            <button
              type="button"
              disabled={stop}
              onClick={() => {
                cancel.current = true;
                setStop(true);
              }}
            >
              {l('עצור אחרי ההתקן הנוכחי', 'Stop after current device')}
            </button>
          )}
          {!review && (
            <small>{l('אפשר להוסיף גם התקן שמנותק כרגע.', 'You can also add a device that is offline.')}</small>
          )}
        </form>
      )}
    </>
  );
}
