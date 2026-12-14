import { useState } from 'react';

const sources = {
  onvif: 'ONVIF',
  hikvision: 'Hikvision · SADP / HiTools',
  dahua: 'Dahua · ConfigTool',
  axis: 'AXIS Device Manager',
  vapix: 'AXIS VAPIX',
  provision: 'Provision-ISR · IP Manager',
  uniview: 'Uniview · EZTools',
  unifi: 'UniFi',
  omada: 'Omada',
  frigate: 'Frigate',
  snmp: 'SNMP',
  vms: 'VMS / NVR',
};
const template =
  'MAC,IP,Name,Manufacturer,Model,Type,Shape,Resolution,Serial,Firmware,Recorder,Channel,Switch,SwitchPort,PoE\r\n';

export default function VideoInventory({ l, post, busy, setBusy, explain, onSaved }) {
  const [source, choose] = useState('onvif');
  const [preview, set] = useState(null);
  const [notice, report] = useState('');
  const [error, fail] = useState('');
  async function run(file) {
    setBusy(true);
    fail('');
    report('');
    try {
      if (file && file.size > 1048576) throw new Error('invalid_video_inventory');
      const text = file ? await file.text() : preview.text;
      const result = await post('/engine/video-inventory', { source, text, commit: !file });
      if (file) set({ text, rows: result.rows });
      else {
        set(null);
        report(l('רשומות שנשמרו', 'Saved records') + ' · ' + result.saved);
        onSaved();
      }
    } catch (e) {
      fail(explain(e.message));
    } finally {
      setBusy(false);
    }
  }
  return (
    <details>
      <summary>{l('מלאי מצלמות וציוד', 'Camera and equipment inventory')}</summary>
      <div className="z-stack">
        <p>
          {l(
            'בחרו יצוא נתונים ללא סיסמאות או כתובות שידור. התאמה לפי MAC בלבד. נתונים נשמרים מקומית אחרי אישור.',
            'Choose a metadata export without credentials or stream URLs. Matched by MAC and stored locally after approval.'
          )}
        </p>
        <div className="z-pair">
          <label>
            {l('מקור המלאי', 'Inventory source')}
            <select
              value={source}
              disabled={busy}
              onChange={(e) => {
                choose(e.target.value);
                set(null);
                report('');
                fail('');
              }}
            >
              {Object.entries(sources).map(([key, name]) => (
                <option key={key} value={key}>
                  {name}
                </option>
              ))}
            </select>
          </label>
          <label>
            {l('קובץ CSV או JSON', 'CSV or JSON file')}
            <input
              type="file"
              accept=".csv,.tsv,.json"
              disabled={busy}
              onChange={(e) => {
                const file = e.target.files[0];
                e.target.value = '';
                if (file) {
                  set(null);
                  run(file);
                }
              }}
            />
          </label>
        </div>
        <a download="HOMEii-inventory.csv" href={'data:text/csv;charset=utf-8,' + encodeURIComponent(template)}>
          {l('תבנית להורדה', 'Download template')}
        </a>
        {preview && (
          <>
            <small>
              {preview.rows.length} · {l('בדקו את הנתונים לפני השמירה', 'Review records before saving')}
            </small>
            <div className="z-stack" style={{ maxHeight: 245, overflow: 'auto' }}>
              {preview.rows.map((d) => (
                <div className="z-copy" key={d.mac}>
                  <strong>{[d.name, d.manufacturer, d.model, d.kind].filter(Boolean).join(' · ')}</strong>
                  <small dir="ltr">
                    {[
                      d.mac,
                      d.ip,
                      d.serial,
                      d.firmware,
                      d.shape,
                      d.resolution,
                      d.recorder,
                      d.channel,
                      d.switch,
                      d.port,
                      d.poe,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </small>
                </div>
              ))}
            </div>
            <div className="z-toolbar">
              <button disabled={busy} className="z-primary" onClick={() => run()}>
                {l('שמירת מלאי', 'Save inventory')}
              </button>
              <button disabled={busy} onClick={() => set(null)}>
                {l('ביטול', 'Cancel')}
              </button>
            </div>
          </>
        )}
        {notice && <small role="status">{notice}</small>}
        {error && <small role="alert">{error}</small>}
      </div>
    </details>
  );
}
