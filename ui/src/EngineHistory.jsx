import { useEffect, useId, useState } from 'react';
import { ResponsiveContainer, AreaChart, Area, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip } from 'recharts';
import { api } from './api';
import { Hardware, IdentityFacts, Status, Switcher, serviceTitle, EventEvidence } from './NetworkViews';

export function Measures({ items }) {
  return (
    <div className="z-measures">
      {items.map(([label, value, unit]) => (
        <div key={label}>
          <small>{label}</small>
          <bdi dir="ltr">
            {value ?? '—'}
            {value != null && <small>{unit}</small>}
          </bdi>
        </div>
      ))}
    </div>
  );
}

export function HistoryGraphs({ history, overview = history, l, language, controls, period, stateName }) {
  const id = useId();
  const locale = language === 'he' ? 'he-IL' : 'en-GB';
  const long = history?.to - history?.from > 86400;
  const date = (t, full = false) =>
    new Date(t * 1000).toLocaleString(locale, {
      ...(long || full ? { day: '2-digit', month: '2-digit' } : {}),
      ...(!long || full ? { hour: '2-digit', minute: '2-digit' } : {}),
    });
  const samples =
    history?.series?.map((bucket, i) => ({
      ...bucket,
      latency: history.metrics?.icmppingsec?.[i]?.value ?? null,
      loss: history.metrics?.icmppingloss?.[i]?.value ?? null,
    })) || [];
  function plot(key, title, unit, bar = false) {
    const Chart = bar ? BarChart : AreaChart;
    const count = samples.filter((p) => p[key] != null).length;
    const single = samples.some(
      (p, i) => p[key] != null && samples[i - 1]?.[key] == null && samples[i + 1]?.[key] == null
    );
    const gradient = id + key;
    const tone = bar ? 'var(--z-amber)' : 'var(--z-detail)';
    return (
      <section className="z-plot">
        <div className="z-between">
          <h3>
            {title} <small>{unit}</small>
          </h3>
          {key === 'latency' && controls}
        </div>
        {history?.error ? (
          <p role="alert">{l('טעינת המדידות נכשלה', 'Measurements unavailable')}</p>
        ) : !history ? (
          <p>{l('טוען מדידות…', 'Loading measurements…')}</p>
        ) : !count ? (
          <p>{l('אין מדידות בטווח הזה', 'No samples in this period')}</p>
        ) : (
          <div
            dir="ltr"
            className={bar ? 'z-loss' : 'z-line-chart'}
            role="img"
            aria-label={title + ' · ' + count + ' ' + l('מקטעים עם נתונים', 'measured intervals')}
          >
            <ResponsiveContainer width="100%" height="100%">
              <Chart data={samples} syncId={id} margin={{ top: 6, right: 10, bottom: 0, left: 0 }}>
                <defs>
                  <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
                    <stop stopColor={tone} stopOpacity=".22" />
                    <stop offset="1" stopColor={tone} stopOpacity=".015" />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} stroke="var(--z-line)" />
                <XAxis
                  dataKey="start"
                  tickFormatter={(v) => date(v)}
                  minTickGap={42}
                  tickLine={false}
                  axisLine={false}
                  tick={{ fill: 'var(--z-muted)', fontSize: 12 }}
                />
                <YAxis
                  width={42}
                  tickCount={bar ? 3 : 4}
                  tickLine={false}
                  axisLine={false}
                  domain={[0, key === 'availability' ? 100 : 'auto']}
                  tick={{ fill: 'var(--z-muted)', fontSize: 12 }}
                />
                <Tooltip
                  contentStyle={{ background: 'var(--z-panel)', border: '1px solid var(--z-line)', borderRadius: 12 }}
                  labelFormatter={(v) => date(v, true)}
                  formatter={(v) => [v + ' ' + unit, title]}
                  cursor={{ stroke: 'var(--z-muted)', fill: 'var(--z-soft)' }}
                />
                {bar ? (
                  <Bar dataKey={key} fill={tone} radius={[3, 3, 0, 0]} isAnimationActive={false} />
                ) : (
                  <Area
                    dataKey={key}
                    stroke={tone}
                    strokeWidth={2}
                    dot={single ? { r: 2, strokeWidth: 0, fill: tone } : false}
                    type="linear"
                    fill={`url(#${gradient})`}
                    connectNulls={false}
                    isAnimationActive={false}
                  />
                )}
              </Chart>
            </ResponsiveContainer>
          </div>
        )}
        {count > 0 && bar && (
          <small>
            {l('שיא אובדן במקטע', 'Peak interval loss')} <bdi>{Math.max(...samples.map((p) => p.loss ?? 0))}%</bdi>
          </small>
        )}
      </section>
    );
  }
  return (
    <div className="z-stack">
      {plot('latency', l('זמן תגובה', 'Response time'), 'ms')}
      {!history?.error && history && plot('loss', l('אובדן מנות', 'Packet loss'), '%', true)}
      {!controls && plot('availability', l('בדיקות מוצלחות', 'Successful checks'), '%')}
      {overview?.series && (
        <div className="z-coverage">
          <div className="z-between">
            <h3>
              {l('זמינות', 'Availability')} · {period}
            </h3>
            <small>
              {l('כיסוי', 'Coverage')} {overview.coverage}% · {overview.samples} {l('בדיקות', 'checks')}
            </small>
          </div>
          <div className="z-history" dir="ltr">
            {overview.series.map((b) => (
              <span
                className={'z-' + b.status}
                key={b.start}
                title={
                  date(b.start, true) +
                  ' · ' +
                  stateName(b.status) +
                  ' · ' +
                  (b.availability == null ? '—' : b.availability + '%')
                }
              />
            ))}
          </div>
          <small>
            {l(
              'אפור מציין היעדר מדידות. הזמינות מחושבת מהבדיקות שנשמרו בלבד.',
              'Grey marks gaps. Availability uses only recorded checks.'
            )}
          </small>
        </div>
      )}
      {(overview?.truncated || history?.truncated) && (
        <div className="z-warning">{l('הדוח חלקי בגלל מגבלת המדידות', 'Partial report · Sample limit reached')}</div>
      )}
    </div>
  );
}

export function DeviceMonitor({ device, history, stale, l, language, stateName, time, events, onService }) {
  const [minutes, setMinutes] = useState(0);
  const [recent, setRecent] = useState(null);
  useEffect(() => {
    if (!minutes || stale) return;
    let cancelled = false,
      pending = false;
    async function load() {
      if (pending) return;
      pending = true;
      try {
        const data = await api(`/engine/hosts/${device.id}/history?minutes=${minutes}`);
        if (!cancelled) setRecent(data);
      } catch {
        if (!cancelled) setRecent({ error: true });
      } finally {
        pending = false;
      }
    }
    load();
    const timer = setInterval(load, 30000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [device.id, minutes, stale]);
  const live = !stale && device.status === 'online';
  const linked = events.filter((e) => e.hostids?.includes(device.id));
  const period = l('24 שעות', '24 hours');
  return (
    <>
      <div className="z-device-hero">
        <div className="z-identity">
          <Hardware device={device} />
          <div className="z-copy">
            <bdi dir="ltr">{device.ip}</bdi>
            {device.local_host && <small className="z-host">{l('שרת הניטור','Monitoring host')} · <bdi>{device.platform || device.reported_name}</bdi></small>}
            {(device.manufacturer || device.model) && (
              <small dir="auto">{[device.manufacturer, device.model].filter(Boolean).join(' · ')}</small>
            )}
            <Status
              status={live && linked.length ? 'warn' : device.status}
              stale={stale}
              stateName={stateName}
              l={l}
            />
            <small>{device.location || device.groups.join(', ')}</small>
          </div>
        </div>
        <Measures
          items={[
            [l('זמן תגובה', 'Response time'), live ? device.latency_ms : null, 'ms'],
            [l('אובדן מנות', 'Packet loss'), live ? device.loss_percent : null, '%'],
            [l('זמינות · יממה', '24h availability'), history?.availability, '%'],
          ]}
        />
      </div>
      {linked.map((e) => (
        <div key={e.id} className="z-warning">
          <strong>{e.service ? serviceTitle(e.service, l(...e.label), l) : e.name}</strong>
          <small>{time(e.since)}</small>
          {!stale && <EventEvidence event={e} l={l}/>}
          {!stale && !e.service && !e.possible_address && !e.identity_conflict && e.upstream_failure &&
            <small>{l('אין מענה גם מהתקן האב','Upstream device also offline')} · {e.upstream_failure.name}</small>}
          {e.reading_stale && <small>{l('דיווח ישן, נדרש אימות', 'Old reading, verify status')}</small>}
          {e.service && onService && (
            <button disabled={stale} onClick={() => onService(e.case_id)}>
              {l('לפרטי הטיפול', 'Review case')}
            </button>
          )}
        </div>
      ))}
      <div className="z-section">
        <HistoryGraphs
          history={minutes ? recent : history}
          overview={history}
          {...{ period, l, language, stateName }}
          controls={
            <Switcher
              label={l('טווח זמן', 'Time range')}
              items={[
                [15, l('15 דק׳', '15 min')],
                [60, l('שעה', '1 hour')],
                [0, period],
              ]}
              value={minutes}
              onChange={(v) => {
                if (v !== minutes) {
                  setRecent(null);
                  setMinutes(v);
                }
              }}
            />
          }
        />
      </div>
      <small>
        {l('בדיקת זמינות אחרונה', 'Last reachability check')} · {time(device.last_check)}
      </small>
      {device.identity_changed && (
        <div className="z-warning" role="status">
          {l('כתובת ה־MAC השתנתה. כדאי לוודא שזה אותו התקן.', 'MAC changed. Check that this is the same device.')}
        </div>
      )}
    </>
  );
}

export function DeviceIdentity({ device, l, admin, review, edit }) {
  return (
    <div className="z-device-identity">
      <div className="z-identity">
        <Hardware device={device} size={94} />
        <div className="z-copy">
          <strong dir="auto">{device.name}</strong>
          <bdi>{device.ip}</bdi>
          {device.video_protocol && <small dir="ltr">{device.video_protocol}</small>}
        </div>
      </div>
      <div className="z-copy">
        <IdentityFacts device={device} l={l} admin={admin} />
        {device.video_hint && (
          <small>
            {l('דיווח לפי IP בלבד, נדרש אימות', 'IP-only report, verify identity')} ·{' '}
            <bdi>
              {[
                device.video_hint.protocol,
                device.video_hint.name,
                device.video_hint.manufacturer,
                device.video_hint.model,
              ]
                .filter(Boolean)
                .join(' · ')}
            </bdi>
          </small>
        )}
        <span dir="ltr">MAC: {device.mac || '—'}</span>
        <span>
          {l('יצרן כרטיס רשת', 'Adapter vendor')} · {device.vendor || '—'}
        </span>
        <span>
          {l('סוג משוער', 'Inferred type')} · {device.device_type || '—'}
        </span>
        <span>
          {l('קטגוריות', 'Categories')} · {device.groups.join(', ') || '—'}
        </span>
      </div>
      {admin && (
        <div className="z-between">
          <button className="z-primary" onClick={review}>
            {l('זיהוי מחדש', 'Identify again')}
          </button>
          <button onClick={edit}>{l('שינוי שם, קטגוריה ואייקון', 'Change name, category and icon')}</button>
        </div>
      )}
    </div>
  );
}
