"""Opt-in delivery of HNM decisions. No AP credentials or radio commands."""
from datetime import datetime
import re
from zoneinfo import ZoneInfo


def settings(data, timezone):
    service = data.get('rf_mobile', '').strip().removeprefix('notify.')
    when = data.get('rf_summary_at', '').strip()
    if service and not re.fullmatch('mobile_app_[a-z0-9_]+', service):
        raise ValueError('invalid_mobile')
    if not when:
        return service, None
    if not service:
        raise ValueError('missing_mobile')
    local = datetime.strptime(when, '%Y-%m-%d %H:%M').replace(tzinfo=ZoneInfo(timezone))
    return service, local


def describe(row):
    name = ' '.join(row['name'].split())[:60]
    decision = row['decision']
    if decision == 'stale':
        return f'{name} · אין מדידה עדכנית'
    if decision == 'insufficient':
        return f'{name} · אין מספיק נתונים להשוואה'
    ch = row['channel']
    if decision == 'consider':
        return (f"{name} · מומלץ לעבור מערוץ {ch} לערוץ {row['suggested']}. "
                f"מדד החפיפה נמוך ב־{row['percent']}% לפחות ב־{row['votes']} סריקות")
    if decision == 'keep':
        return f"{name} · להישאר בערוץ {ch}. אין יתרון עקבי ב־{row['votes']} סריקות"
    return f"{name} · ערוץ {ch}, עדיין באיסוף ({row.get('votes',0)}/{row.get('required',5)})"


class RadioDelivery:
    """Keep a durable cursor independent of the site's general incident threshold."""

    def __init__(self, service, due, store):
        self.service, self.due, self.store = service, due, store
        self.state = None

    async def update(self, dashboard, now, send):
        if self.state is None:
            self.state = await self.store.async_load() or {}
        if self.due and now < self.due.timestamp():
            return
        report_id = self.due.isoformat() if self.due else None
        summary = bool(report_id and self.state.get('summary') != report_id
                       and now - self.due.timestamp() < 12 * 3600)
        rows = dashboard.get('rf_5ghz', [])
        source = dashboard.get('source')
        delivered = self.state.get('sent', []) if self.state.get('source') == source else []
        active = [r for r in rows if r.get('decision') == 'consider' and r.get('incident')]
        selected = rows if summary else [r for r in active if r['incident'] not in delivered]
        if not summary and not selected:
            return
        title = 'HNM · סיכום 5GHz' if summary else 'HNM · המלצת ערוץ 5GHz'
        lines = [describe(r) for r in selected]
        if not lines:
            lines.append('אין כרגע נתוני סריקה זמינים. מומלץ להמתין.')
        if any(r['decision'] == 'consider' for r in selected):
            lines.append('שינוי רק באישורך. הערוצים לא שונו.')
        ids = [r['incident'] for r in active]
        tag = ('summary-' + report_id) if summary else f'{source}-{max(ids)}'
        await send('notify', self.service, {
            'title': title, 'message': '\n'.join(lines),
            'data': {'tag': 'hnm-5ghz-' + tag},
        }, blocking=True)
        if source:
            self.state.update(source=source, sent=ids)
        if summary:
            self.state['summary'] = report_id
        await self.store.async_save(self.state)
