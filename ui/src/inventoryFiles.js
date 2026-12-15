export function download(name, text, type = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function csvTable(values) {
  const escape = (v) =>
    '"' +
    String(v ?? '')
      .replaceAll('"', '""')
      .replace(/^\s*[=+@-]/, "'$&") +
    '"';
  return '\uFEFF' + values.map((r) => r.map(escape).join(',')).join('\r\n');
}

export function inventoryCsv(rows) {
  const values = [
    [
      'Name',
      'IP',
      'Status',
      'Group',
      'Groups',
      'Location',
      'Critical',
      'Latency ms',
      'Loss %',
      'Icon',
      'Manufacturer',
      'Model',
      'Notes',
      'Pinned',
      'Paused',
      'MAC',
      'Hostname',
      'Vendor',
      'Labels',
    ],
    ...rows.map((d) => [
      d.name,
      d.ip,
      d.status,
      d.group || d.groups?.[0],
      d.groups?.join(', '),
      d.location,
      d.critical,
      d.latency_ms,
      d.loss_percent,
      d.icon,
      d.manufacturer,
      d.model,
      d.notes,
      d.pinned,
      d.paused,
      d.mac,
      d.hostname,
      d.vendor,
      d.labels,
    ]),
  ];
  return csvTable(values);
}

export function exportInventory(rows) {
  download('homeii-zabbix-inventory.csv', inventoryCsv(rows), 'text/csv;charset=utf-8');
}
