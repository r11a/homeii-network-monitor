"""Run mobile delivery against a fake HA store and service, never a real phone."""
import asyncio
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

spec = spec_from_file_location("rf_notify",Path(__file__).parents[1]/"custom_components/homeii_network_monitor/rf_notify.py")
rf = module_from_spec(spec)
spec.loader.exec_module(rf)
config = {'rf_mobile':'notify.mobile_app_phone','rf_summary_at':'2026-12-27 15:00'}
service, due = rf.settings(config,'Asia/Jerusalem')
at = due.timestamp()
roof = dict(name='Roof',decision='consider',incident=87,channel=149,suggested=36,percent=42,votes=5)
office = dict(name='Office',decision='keep',channel=153,votes=5)


def test_mobile_time_and_target():
    from datetime import timezone
    assert due.astimezone(timezone.utc).hour == 13 and service=='mobile_app_phone'
    assert rf.settings({},'UTC')==('',None)
    for bad in ({'rf_mobile':'notify.group'}, {'rf_mobile':''}, {'rf_summary_at':'tomorrow'}):
        with pytest.raises(ValueError):
            rf.settings({**config,**bad},'Asia/Jerusalem')


def test_summary_and_new_cases_survive_restart():
    store, send = AsyncMock(), AsyncMock()
    store.async_load.return_value = None
    radio = rf.RadioDelivery(service,due,store)
    def deliver(stamp,*rows):
        asyncio.run(radio.update({'source':'a','rf_5ghz':list(rows)},stamp,send))
    deliver(at-1,roof,office)
    send.assert_not_awaited()
    deliver(at,roof,office)
    domain,target,payload = send.await_args.args
    assert (domain,target)==('notify','mobile_app_phone')
    assert all(v in payload['message'] for v in ('Office','Roof','149','36','42%','153'))
    store.async_load.return_value = store.async_save.await_args.args[0].copy()
    radio = rf.RadioDelivery(service,due,store)
    deliver(at+60,roof,office)
    deliver(at+120,dict(roof,incident=None),office)
    deliver(at+180,office)
    assert send.await_count==1
    deliver(at+86400,dict(roof,incident=90),office)
    assert send.await_count==2 and 'Office' not in send.await_args.args[2]['message']


@pytest.mark.parametrize('rows',[[],[office],[dict(name='Roof',decision='stale')],[dict(office,decision='collecting',votes=3)]])
def test_quiet_report_and_retry(rows):
    store, send = AsyncMock(), AsyncMock()
    store.async_load.return_value = {}
    radio = rf.RadioDelivery(service,due,store)
    data = {'source':'a','rf_5ghz':rows}
    send.side_effect = RuntimeError
    with pytest.raises(RuntimeError):
        asyncio.run(radio.update(data,at,send))
    store.async_save.assert_not_awaited()
    send.side_effect = None
    asyncio.run(radio.update(data,at+60,send))
    asyncio.run(radio.update(data,at+120,send))
    assert send.await_count==2
    assert 'סיכום' in send.await_args.args[2]['title'] and 'לעבור' not in send.await_args.args[2]['message']
