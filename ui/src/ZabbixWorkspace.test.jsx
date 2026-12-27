import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { api } from './api';
import ZabbixWorkspace from './ZabbixWorkspace';
import SwitchControl from './SwitchControl';
import { Hardware, CategoryPicker } from './EquipmentArt';
import { Incidents } from './NetworkViews';
import { BulkEditor, IdentityReview, Telemetry } from './DeviceAdmin';

vi.mock('./api', () => ({ api: vi.fn() }));
let configured, stale, role, deviceStatus;
beforeEach(() => {
  configured = true; stale = false; role = 'admin'; deviceStatus = 'online'; localStorage.clear();
  localStorage.setItem('homeii-engine-language', 'en');
  api.mockReset().mockImplementation(async (path) => {
    if (path === '/auth/session') return { authenticated: true, user: { role, username: 'operator' } };
    if (path === '/engine/config') return { configured, active: configured, local_bundle: true };
    if (path.startsWith('/engine/devices')) return { devices: [{ id: '42', name: 'Camera', ip: '192.0.2.4', status: deviceStatus, groups: ['Cameras'], last_check: 1 }],
      events: [], counts: { total: 1, online: 1, offline: 0, unknown: 0, problems: 0 }, total: 1, updated_at: Math.floor(Date.now()/1000), stale, error: stale ? 'engine_unreachable' : '' };
    if (path.endsWith('/history')) return { samples: 0, availability: null, coverage: 0, series: [] };
    return { ok: true };
  });
});

it('previews affected connections, cancels safely and distinguishes PoE from device recovery',async()=>{
  api.mockResolvedValueOnce({ticket:'first',enabled:true,impact:[{name:'Roof',mac:'00:11:22:33:44:55'}]})
    .mockResolvedValueOnce({ticket:'second',enabled:true,impact:[]})
    .mockResolvedValueOnce({verified:true,enabled:true,recovery:'unknown'});
  render(<SwitchControl main={{id:'42',ip:'10.0.1.2',name:'Main'}} port={{port:'Desk',control:['poe_cycle']}} l={(_,en)=>en}/>);
  fireEvent.click(screen.getByText('Restart PoE'));
  expect(await screen.findByText('Roof')).toBeTruthy();
  fireEvent.click(screen.getByText('Cancel'));
  expect(api).toHaveBeenCalledTimes(1);
  expect(JSON.parse(api.mock.calls[0][1].body)).toEqual({expected_ip:'10.0.1.2',port:'Desk',action:'poe_cycle'});
  fireEvent.click(screen.getByText('Restart PoE'));
  fireEvent.click(await screen.findByText('Confirm action'));
  expect(await screen.findByText(/Device recovery unverified/)).toBeTruthy();
  expect(JSON.parse(api.mock.calls[2][1].body).ticket).toBe('second');
});

it('surfaces a changed address and requires confirmation before updating monitoring',async()=>{
  const original=api.getMockImplementation();
  const change={id:4,host:'42',severity:4,code:'ip_changed',name:'Camera · 192.0.2.4 → 192.0.2.8',origin:'ARP',mac:'00:11:22:33:44:55',old_ip:'192.0.2.4',new_ip:'192.0.2.8'};
  guardData();
  const base=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await base(path,options);
    if(path.startsWith('/engine/devices')){
      data.moves={count:1,name:change.name};
      data.service_events=[{id:'guard-4',case_id:4,name:change.name,service:'ip_changed',severity:4,since:1,
        hostids:['42'],hosts:{'42':'Camera'},old_ip:change.old_ip,new_ip:change.new_ip,label:['שינוי כתובת IP','IP address changed']}];
    }
    if(path==='/engine/guard'){
      data.findings=[change];
      data.fields.ip_changed={rule:'event',label:['שינוי כתובת IP','IP address changed'],help:['אימות','Verify lease']};
    }
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Security/}));
  fireEvent.click(await screen.findByText('Connect sources'));
  fireEvent.click(await screen.findByRole('button',{name:'IP address changed · 1'}));
  const details=within(screen.getByRole('region',{name:'IP address changed · 1'}));
  fireEvent.click(details.getByText('192.0.2.4 → 192.0.2.8'));
  await screen.findByText('Update monitoring address');
  fireEvent.click(screen.getByText('Update monitoring address'));
  expect(api.mock.calls.some(([url])=>url.endsWith('/move'))).toBe(false);
  fireEvent.click(screen.getByText('Confirm address change'));
  await waitFor(()=>expect(api.mock.calls.some(([url])=>url==='/engine/guard/4/move')).toBe(true));
  api.mockImplementation(original);
});

it('saves IP following explicitly and opens the automatic update in address history',async()=>{
  const original=api.getMockImplementation();
  const change={id:7,host:'42',name:'Camera',old_ip:'10.0.0.2',new_ip:'10.0.0.3',stamp:123,total:1};
  const rules={enabled:false,severity:2,recovery:true,minutes:15,follow_ip:false};
  api.mockImplementation(async(path,options)=>{
    if(path==='/engine/rules') return rules;
    if(path.startsWith('/engine/timeline?'))return {entries:[{seq:4,action:'recovered',actor:'HNM',
      code:'ip_changed',detail:'Camera · 10.0.0.2 → 10.0.0.3',stamp:123}]};
    const data=await original(path,options);
    if(path.startsWith('/engine/devices'))data.moves={count:0,recent:[change]};
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Setup'}));
  fireEvent.click(await screen.findByRole('button',{name:'Notifications'}));
  const option=await screen.findByLabelText('Follow IP changes automatically');
  expect(option.checked).toBe(false);
  fireEvent.click(option);
  fireEvent.click(screen.getByRole('button',{name:'Save rules'}));
  await waitFor(()=>expect(api.mock.calls.some(([path,opts])=>path==='/engine/rules'&&opts?.method==='POST'&&
    JSON.parse(opts.body).follow_ip)).toBe(true));
  fireEvent.click(await screen.findByRole('button',{name:'IP address changed · 1'}));
  expect(screen.getByText('Updated automatically in the last 24h')).toBeTruthy();
  fireEvent.click(screen.getByText('10.0.0.2 → 10.0.0.3'));
  await screen.findByText('Monitoring address updated automatically');
  expect(api.mock.calls.some(([path])=>path==='/engine/timeline?host=42&page=1&addresses=true')).toBe(true);
});

it('previews equipment and requires an explicit import',async()=>{
  const original=api.getMockImplementation();
  const imports=[];
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/identity-review')return {rows:[]};
    if(path==='/engine/video-inventory'){
      const body=JSON.parse(opts.body);imports.push(body);
      return body.commit?{saved:1}:{rows:[{model:'AXIS P3265-LVE',mac:'00:11:22:33:44:55',kind:'camera'}]};
    }
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(await screen.findByText('Identify and classify'));
  fireEvent.click(await screen.findByText('Camera and equipment inventory'));
  fireEvent.change(screen.getByLabelText('Inventory source'),{target:{value:'axis'}});
  fireEvent.change(screen.getByLabelText('CSV or JSON file'),{target:{files:[{size:64,text:async()=>'MAC,Model\n00:11:22:33:44:55,AXIS P3265-LVE'}]}});
  await screen.findByText(/AXIS P3265-LVE/);
  expect(imports[0].commit).toBe(false);
  fireEvent.click(screen.getByText('Save inventory'));
  await waitFor(()=>expect(imports[1]).toMatchObject({source:'axis',commit:true}));
});


it('keeps linked readings accessible without repeating a disconnection in the queue',()=>{
  const onService=vi.fn();
  const host={hostids:['42'],hosts:{42:'Lobby'},acknowledged:false,since:30,severity:3};
  const events=[
    {...host,id:'1',name:'Offline',diagnosis:{code:'verify_path'}},
    {...host,id:'guard-12',case_id:12,service:'missing.loss',label:['אובדן','Loss'],symptom:true,related_to:'1'},
    {...host,id:'guard-13',case_id:13,service:'ip_changed',label:['כתובת','IP'],old_ip:'192.0.2.1',new_ip:'192.0.2.2',move_state:'unseen'},
  ];
  render(<Incidents events={events} canAcknowledge onService={onService} l={(_,en)=>en} time={String}/>);
  expect(screen.getAllByRole('article')).toHaveLength(2);
  expect(screen.getByText(/of 3 alerts/)).toBeTruthy();
  expect(screen.getByText('No current match')).toBeTruthy();
  fireEvent.click(screen.getByText(/Missing measurements/));
  fireEvent.click(screen.getByRole('button',{name:'Loss'}));
  expect(onService).toHaveBeenCalledWith(12);
  fireEvent.click(screen.getByText('Pending'));
  expect(screen.getAllByRole('article')).toHaveLength(2);
});

it('distinguishes monitor health from device uptime and shows the last successful collection',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    const data=await original(path,opts);
    if(path.startsWith('/engine/devices'))data.monitor_health={state:'partial',rows:[
      {key:'probes',state:'ok',current:48,total:48},{key:'collector',state:'late',stamp:123}
    ]};
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Monitoring health · Partial monitoring'}));
  const dialog=within(screen.getByRole('dialog'));
  expect(dialog.getByText('48 / 48')).toBeTruthy();
  expect(dialog.getByText('Overdue')).toBeTruthy();
  expect(dialog.getByText(/Last success/)).toBeTruthy();
});

it('shows measured handover times and filters the pending escalation',async()=>{
  api.mockResolvedValue({total:3,acknowledged:2,recovered:0,response:180,recovery:null,escalations:1});
  const events=[
    {id:'1',name:'Uplink',since:20,acknowledged:false,escalated:true,severity:4,diagnosis:{code:'shared_path',window:24,critical_count:1},impact:[{id:'3',name:'Lobby',critical:true}]},
    {id:'2',name:'Spare',since:15,acknowledged:true,owner:'Admin',severity:2},
  ];
  render(<Incidents events={events} canAcknowledge l={(_,en)=>en} time={String}/>);
  expect(screen.getByText(/Maximum time difference/)).toBeTruthy();
  fireEvent.click(screen.getByText(/Shift handover/));
  expect(await screen.findByText('3 min · 2')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:/Escalated and waiting/}));
  expect(screen.queryByText('Spare')).toBeNull();
  expect(screen.getByText('Uplink')).toBeTruthy();
});

it('clears hidden selections when reviewing identity conflicts',async()=>{
  api.mockResolvedValue({registry:true,rows:[
    {id:'1',ip:'192.0.2.1',name:'Lobby',groups:['לזיהוי'],uncategorized:true,changes:{group:'מצלמות'}},
    {id:'2',ip:'192.0.2.2',name:'Kitchen',groups:['Site'],conflict:true,changes:{}},
  ]});
  render(<IdentityReview l={(_,en)=>en}/>);
  expect((await screen.findByLabelText('Categorized')).value).toBe(0);
  fireEvent.change(screen.getByLabelText('Filter identity review'),{target:{value:'conflict'}});
  expect(screen.queryByText(/Lobby/)).toBeNull();
  expect(screen.getByText(/Sources disagree/)).toBeTruthy();
  expect(screen.getByRole('button',{name:/Apply selected/}).disabled).toBe(true);
});

it('uses distinct product art for combined category labels and matches every picker option', () => {
  const labels=['אבטחה ובקרת כניסה','בית חכם ו־IoT','לזיהוי','מדיה וציוד היקפי','מחשוב ורשת','מצלמות ווידאו'];
  const {container,rerender}=render(<>{labels.map(name=><Hardware key={name} name={name}/>)}<Hardware name="Lobby" type="switch"/></>);
  const kinds=()=>Array.from(container.querySelectorAll('.z-art'),el=>el.dataset.kind);
  expect(kinds()).toEqual(['access','smart','unidentified','media','compute','camera','switch']);
  expect(container.querySelectorAll('.z-art img')).toHaveLength(7);
  for(const language of [0,1]){
    rerender(<CategoryPicker groups={[{name:'Lobby'}]} l={(...args)=>args[language]} profile={{}}/>);
    const options=Array.from(container.querySelectorAll('option')).slice(1);
    expect(options.length).toBeGreaterThanOrEqual(42);
    rerender(<>{options.map(o=><Hardware key={o.value} name={o.textContent}/>)}</>);
    expect(kinds()).toEqual(options.map(o=>o.value));
    expect(container.querySelectorAll('.lucide')).toHaveLength(0);
    for(const tile of container.querySelectorAll('.z-art')) expect(tile.querySelector('img[src], svg > :not(defs)')).toBeTruthy();
  }
});

it('distinguishes Hebrew equipment icons and restores a custom site category icon',async()=>{
  const fallback=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    const data=await fallback(path,opts);
    if(path.startsWith('/engine/devices'))data.groups=['מקליטים','מתגים','נתבים','אינטרקום','Lobby'].map(name=>({name,total:1,online:1}));
    return data;
  });
  const first=render(<ZabbixWorkspace/>);
  await screen.findByText('Lobby');
  const icons=()=>Array.from(document.querySelectorAll('.z-category .z-art')).map(x=>x.dataset.kind);
  expect(icons().slice(0,4)).toEqual(['recorder','switch','router','intercom']);
  fireEvent.click(screen.getByRole('button',{name:'My view'}));
  fireEvent.click(screen.getByText('Category icons'));
  fireEvent.change(screen.getByLabelText('Lobby'),{target:{value:'ptz'}});
  fireEvent.click(screen.getByText('Save for my account in this browser'));
  first.unmount();
  render(<ZabbixWorkspace/>);
  await screen.findByText('Lobby');
  expect(icons().at(-1)).toBe('ptz');
});


function guardData(){
  const fallback = api.getMockImplementation();
  api.mockImplementation(async(path,options) => path === '/engine/guard' ? {
    scores:{network:{known:1,total:1,value:100},video:{known:0,total:2,value:null},home:{known:0,total:0,value:null},policy:{known:0,total:3,value:null}},
    devices:[{id:'42',name:'Camera',kind:'camera',ip:'192.0.2.4',checks:{},days:1}],
    findings:[{id:9,host:'42',name:'Camera',severity:4,code:'recording_age',value:700,limit:300,origin:'vms',opened:1}],
    fields:{recording_age:{label:['הקלטה','Recording age'],unit:'s',help:['בדוק','Check recording storage']}},
    profiles:{camera:['recording_age']},sources:{vms:['recording_age']},keys:[],sites:[],closed:[]
  }:fallback(path,options));
}

it('opens the exact service case from the control room without acknowledging the network event',async()=>{
  guardData();
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await original(path,options);
    if(path.startsWith('/engine/devices')) data.service_events=[{
      id:'guard-9',case_id:9,name:'Lobby',network_status:'online',service:'recording_age',label:['הקלטה','Recording age'],
      origin:'vms',since:1,severity:4,hostids:['42'],uplink:{name:'Rack',port:'07',up:false,watts:0,errors:0,stamp:1}
    }];
    if(path==='/engine/guard') data.findings.unshift({...data.findings[0],id:8,name:'Different case'});
    return data;
  });
  render(<ZabbixWorkspace/>);
  expect(await screen.findByText('Recording overdue')).toBeTruthy();
  expect(screen.getByText(/Network reachable/)).toBeTruthy();
  expect(screen.getByText('07')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Review case'}));
  expect(await screen.findByText('Check recording storage')).toBeTruthy();
  expect(screen.queryByText('Different case')).toBeNull();
  expect(api.mock.calls.some(([path])=>path.includes('acknowledge'))).toBe(false);
  fireEvent.click(screen.getByText('All service cases'));
  expect(await screen.findByText('Different case')).toBeTruthy();
});

it('keeps link confirmation separate from identity edits',async()=>{
  const link={id:'50',name:'SW Main',port:'04',ip:'192.0.2.22'};
  api.mockResolvedValue({registry:true,rows:[{id:'42',ip:'192.0.2.4',name:'Front',groups:['HOMEii'],changes:{group:'Cameras'},link}]});
  const post=vi.fn().mockResolvedValue({ok:true});
  render(<IdentityReview post={post} refresh={()=>{}} setBusy={()=>{}} l={(_,en)=>en}/>);
  fireEvent.change(await screen.findByLabelText('Filter identity review'),{target:{value:'links'}});
  expect(screen.getByRole('button',{name:/Apply selected/}).disabled).toBe(true);
  fireEvent.click(screen.getByText('SW Main'));
  fireEvent.click(screen.getByRole('button',{name:/Apply selected/}));
  await waitFor(()=>expect(post).toHaveBeenCalledTimes(1));
  expect(post.mock.calls[0][1]).toMatchObject({parent:'50',link});
  expect(post.mock.calls[0][1].group).toBeUndefined();
  expect(await screen.findByText('Suggested updates · 1')).toBeTruthy();
});

it('checks a reference list without writing to inventory',async()=>{
  api.mockResolvedValue({registry:true,rows:[]});
  const post=vi.fn().mockResolvedValue({matched:49,total:58,differences:[{mac:'02:00:00:00:00:01',name:'Front',reason:'missing'}]});
  render(<IdentityReview post={post} setBusy={()=>{}} l={(_,en)=>en}/>);
  fireEvent.click(await screen.findByText('Check identification accuracy'));
  fireEvent.change(screen.getByLabelText('Reference list · CSV'),{target:{files:[{size:64,text:async()=>'sample'}]}});
  expect(await screen.findByText('Needed for 85% · 1')).toBeTruthy();
  expect(screen.getByText('No MAC match')).toBeTruthy();
  expect(post.mock.calls).toEqual([['/engine/identity-review/check',{text:'sample'}]]);
});


it('shows unknown service coverage and evidence before an operator accepts an incident',async()=>{
  guardData();
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button',{name:/Security/}));
  expect(await screen.findByText('0 / 2')).toBeTruthy();
  fireEvent.click(screen.getByText('Recording overdue'));
  expect(await screen.findByText('Check recording storage')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Accept incident'}));
  await waitFor(()=>expect(api.mock.calls.some(([url,options])=>url==='/engine/guard/9/acknowledge' && JSON.parse(options.body).action==='accept')).toBe(true));
});

it('keeps installer connections out of viewer mode',async()=>{
  role='viewer'; guardData();
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button',{name:/Security/}));
  await screen.findByText('0 / 2');
  expect(screen.queryByText('Connect sources')).toBeNull();
  expect(screen.getByRole('button',{name:/Policy/}).disabled).toBe(true);
  expect(screen.queryByText('Accept incident')).toBeNull();
});

it('updates an open device dialog when a fresh snapshot reports an outage', async () => {
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: /Camera/ }));
  expect(within(screen.getByRole('dialog')).getByText('Online')).toBeTruthy();
  deviceStatus = 'offline';
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(within(screen.getByRole('dialog')).getByText('Offline')).toBeTruthy());
});

it('offers manual entry with clear fields and submits the host', async () => {
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: 'Add device' }));
  fireEvent.change(screen.getByLabelText('IP address'), { target: { value: '192.0.2.8' } });
  fireEvent.change(screen.getByLabelText('Device name'), { target: { value: 'New camera' } });
  fireEvent.click(screen.getByRole('button', { name: 'Save and monitor' }));
  await waitFor(() => expect(api.mock.calls.some(([path, options]) => path === '/engine/hosts' && JSON.parse(options.body).name === 'New camera')).toBe(true));
});

it('previews matched hardware without overwriting manual entry or leaving stale details', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => path === '/engine/identity?ip=192.0.2.15'
    ? { ip:'192.0.2.15', suggested_name:'Panel', reported_name:'Panel', mac:'02:00:00:00:00:15', manufacturer:'Acme', model:'Touch 5', field_sources:{ model:'ha_mac' } }
    : original(path, options));
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: 'Add device' }));
  const dialog = within(screen.getByRole('dialog'));
  fireEvent.change(dialog.getByLabelText('IP address'), { target: { value:'192.0.2.15' } });
  fireEvent.change(dialog.getByLabelText('Device name'), { target: { value:'Custom' } });
  expect(await dialog.findByText('Touch 5')).toBeTruthy();
  expect(dialog.getByText('Home Assistant · MAC')).toBeTruthy();
  expect(dialog.getByLabelText('Device name').value).toBe('Custom');
  fireEvent.change(dialog.getByLabelText('IP address'), { target: { value:'192.0.2.16' } });
  expect(dialog.queryByText('Touch 5')).toBeNull();
});

it('finds a discovered model and preselects its reported name for review', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => path === '/engine/discovery'
    ? { devices:[{ ip:'192.0.2.15', name:'192.0.2.15', suggested_name:'Studio panel', manufacturer:'Acme', model:'Touch 5' }] }
    : original(path, options));
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: 'Setup' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Show discovered devices' }));
  fireEvent.change(await screen.findByLabelText('Search discovered devices'), { target: { value:'Touch 5' } });
  fireEvent.click(await screen.findByText('Studio panel'));
  fireEvent.click(screen.getByRole('button', { name:'Continue (1)' }));
  expect(screen.getByDisplayValue('Studio panel')).toBeTruthy();
  expect(screen.getByText('Acme · Touch 5')).toBeTruthy();
});

it('shows listener status and carries the recorder category through discovery review', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => path === '/engine/discovery'
    ? {video_listeners:{SADP:{listening:true,count:1},ONVIF:{listening:false,count:0}},
       devices:[{ip:'192.0.2.22',name:'192.0.2.22',suggested_name:'Lobby recorder',model:'DS-7608NI-K2',
         video_protocol:'SADP',device_type:'recorder',suggested_group:'מקליטים'}]}
    : original(path, options));
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:'Setup'}));
  fireEvent.click(await screen.findByRole('button', {name:'Show discovered devices'}));
  expect(await screen.findByText(/SADP · 1.*ONVIF · Unavailable/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Search discovered devices'), {target:{value:'SADP'}});
  fireEvent.click(screen.getByText('Lobby recorder'));
  fireEvent.click(screen.getByRole('button',{name:'Continue (1)'}));
  expect(await screen.findByText('מקליטים')).toBeTruthy();
});

it('shows identification details and labels device type as inferred', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => path === '/engine/discovery'
    ? { devices: [{ ip: '192.168.1.4', name: 'camera-front', mac: '00:40:8c:12:34:56', vendor: 'Axis', device_type: 'camera', last_seen: 10 }] }
    : original(path, options));
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: 'Setup' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Show discovered devices' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Identification 192.168.1.4' }));
  expect(await screen.findByText('MAC: 00:40:8c:12:34:56')).toBeTruthy();
  expect(screen.getByText('Network adapter vendor: Axis')).toBeTruthy();
  expect(screen.getByText('Type inferred from name: camera')).toBeTruthy();
});

it('starts monitoring with only an address and inherits the current category', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    if (path === '/engine/hosts') return { id: '47', ip: '192.0.2.47', name: '192.0.2.47' };
    const data = await original(path, options);
    if (path.startsWith('/engine/devices')) data.groups = [{ name: 'Cameras', total: 1, online: 1 }];
    return data;
  });
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: /Cameras/ }));
  fireEvent.click(screen.getByRole('button', { name: 'Add device' }));
  const dialog = within(screen.getByRole('dialog'));
  expect(dialog.getByRole('combobox',{name:'Category'}).value).toBe('Cameras');
  fireEvent.change(dialog.getByLabelText('IP address'), { target: { value: ' 192.0.2.47 ' } });
  fireEvent.click(dialog.getByRole('button', { name: 'Save and monitor' }));
  fireEvent.click(await dialog.findByRole('button', { name: 'Open device' }));
  const [, options] = api.mock.calls.find(([path]) => path === '/engine/hosts');
  expect(JSON.parse(options.body)).toEqual({ ip:'192.0.2.47', name:'', group:'Cameras', location:'', critical:false });
  await waitFor(() => expect(api).toHaveBeenCalledWith('/engine/hosts/47/history'));
});

it('preserves metadata, keeps only failed selections and never resubmits a success', async () => {
  const original = api.getMockImplementation();
  const sent = [];
  api.mockImplementation(async (path, options) => {
    if (path === '/engine/discovery') return { devices: [
      { ip:'192.0.2.7', name:'front' }, { ip:'192.0.2.8', name:'back' }
    ] };
    if (path === '/engine/hosts') {
      sent.push(JSON.parse(options.body));
      if (sent.length === 2) throw new Error('engine_request_rejected');
      return {id:String(sent.length)};
    }
    return original(path, options);
  });
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:'Add device'}));
  const dialog = within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByRole('button', {name:'Discovered'}));
  fireEvent.click(await dialog.findByLabelText('Select page'));
  expect(sent).toHaveLength(0);
  fireEvent.click(dialog.getByRole('button', {name:'Continue (2)'}));
  fireEvent.change(dialog.getByRole('combobox'), { target: { value: '' } });
  fireEvent.change(dialog.getByLabelText('Category name'), { target: { value: 'CCTV' } });
  fireEvent.click(dialog.getByText('Location and priority'));
  fireEvent.change(dialog.getByLabelText('Location'), { target: { value: 'Lobby' } });
  fireEvent.click(dialog.getByLabelText('Critical priority in the control room'));
  fireEvent.click(dialog.getByRole('button', {name:'Monitor 2 devices'}));
  expect((await dialog.findByRole('alert')).textContent).toContain('rejected');
  expect(dialog.queryByDisplayValue('front')).toBeNull();
  expect(dialog.getByDisplayValue('back')).toBeTruthy();
  fireEvent.click(dialog.getByRole('button', {name:'Save and monitor'}));
  expect(await dialog.findByText('2 devices added')).toBeTruthy();
  expect(sent.map(d=>d.ip)).toEqual(['192.0.2.7','192.0.2.8','192.0.2.8']);
  expect(sent[0]).toMatchObject({ name:'front', group:'CCTV', location:'Lobby', critical:true });
  expect(sent[2]).toEqual(sent[1]);
});

it('locates an existing address after a duplicate instead of attempting another creation', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    if (path === '/engine/hosts') throw new Error('duplicate_address');
    return original(path, options);
  });
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:'Add device'}));
  fireEvent.change(screen.getByLabelText('IP address'), {target:{value:'192.0.2.4'}});
  fireEvent.click(screen.getByRole('button', {name:'Save and monitor'}));
  fireEvent.click(await screen.findByRole('button', {name:'Find in inventory'}));
  await waitFor(()=>expect(api.mock.calls.some(([path])=>path.includes('search=192.0.2.4'))).toBe(true));
  expect(api.mock.calls.filter(([path]) => path === '/engine/hosts')).toHaveLength(1);
});

it('marks lost monitoring explicitly instead of displaying a live success', async () => {
  stale = true; render(<ZabbixWorkspace />);
  expect((await screen.findByRole('alert')).textContent).toContain('Monitoring unavailable');
  expect(screen.queryByText('Monitoring live')).toBeNull();
});

it('shows pending discovery separately from an empty inventory and reviews all pages without adding automatically', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    if(path === '/engine/discovery?summary=true')return {pending:58,networks:['192.0.2.0/24']};
    if(path === '/engine/discovery')return {devices:Array.from({length:58},(_,i)=>({ip:'192.0.2.'+(i+1),name:'Unit '+(i+1)}))};
    if(path.startsWith('/engine/devices'))return {devices:[],total:0,counts:{total:0},groups:[],events:[]};
    return original(path, options);
  });
  render(<ZabbixWorkspace/>);
  const pending=await screen.findByRole('button',{name:/58 devices awaiting approval/});
  expect(await screen.findByText('Monitored devices')).toBeTruthy();
  fireEvent.click(pending);
  fireEvent.click(await screen.findByRole('button',{name:'Select all matches (58)'}));
  fireEvent.click(screen.getByRole('button',{name:'Continue (58)'}));
  expect(screen.getByRole('button',{name:'Monitor 58 devices'})).toBeTruthy();
  expect(api.mock.calls.filter(([path])=>path==='/engine/hosts')).toHaveLength(0);
});

it('does not show administration to a control-room operator', async () => {
  role = 'control'; render(<ZabbixWorkspace />);
  await screen.findByText('Control room');
  expect(screen.queryByRole('button', { name: 'Add device' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Setup' })).toBeNull();
});

it('explains local automatic initialization without exposing configuration code', async () => {
  configured = false; render(<ZabbixWorkspace />);
  expect(await screen.findByText('Preparing your local monitoring engine')).toBeTruthy();
  expect(screen.queryByText('JSON')).toBeNull();
});

it('edits metadata through the engine and offers pause', async () => {
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:/Camera/}));
  fireEvent.click(screen.getByText('Edit device'));
  fireEvent.change(screen.getByLabelText('Name'), {target:{value:'Gate camera'}});
  fireEvent.click(screen.getByRole('button', {name:'Save'}));
  await waitFor(()=>expect(api.mock.calls.some(([path, options]) => path === '/engine/hosts/42/update' && JSON.parse(options.body).name === 'Gate camera')).toBe(true));
});

it('saves a category icon in this browser from inside the selected category', async () => {
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    const data=await original(path,opts);
    if(path.startsWith('/engine/devices')) data.groups=[{name:'Cameras',total:1,online:1}];
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Cameras/}));
  fireEvent.click(await screen.findByRole('button',{name:'Category icon'}));
  fireEvent.click(screen.getByRole('button',{name:'Dome camera'}));
  fireEvent.click(screen.getByRole('button',{name:'Save in this browser'}));
  expect(JSON.parse(localStorage.getItem('homeii-desk-operator'))['icon.Cameras']).toBe('dome');
  expect(api.mock.calls.some(([url])=>url.includes('/update'))).toBe(false);
});

it('keeps edits across tabs and changes the icon and category without touching external Zabbix groups',async()=>{
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByRole('button',{name:'Edit device'}));
  expect(dialog.getByText(/Zabbix memberships/)).toBeTruthy();
  fireEvent.click(dialog.getByRole('button',{name:'＋ New'}));
  fireEvent.change(dialog.getByLabelText('Category name'),{target:{value:'Entrance'}});
  fireEvent.click(dialog.getByRole('button',{name:'Dome camera'}));
  fireEvent.click(dialog.getByRole('button',{name:'Identity'}));
  fireEvent.click(dialog.getByRole('button',{name:'Edit device'}));
  expect(dialog.getByLabelText('Category name').value).toBe('Entrance');
  expect(dialog.getByRole('button',{name:'Dome camera'}).getAttribute('aria-pressed')).toBe('true');
  fireEvent.click(dialog.getByRole('button',{name:'Save'}));
  await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull());
  const request=api.mock.calls.find(([url])=>url==='/engine/hosts/42/update');
  expect(JSON.parse(request[1].body)).toEqual({category:'Entrance',icon:'dome'});
  const art=render(<Hardware device={{icon:'dome',groups:['Switches'],name:'Camera'}}/>);
  expect(art.container.querySelector('[data-kind]').dataset.kind).toBe('dome');
});

it('edits only the chosen unidentified devices when there are zero proposals', async()=>{
  const original=api.getMockImplementation();
  const rows=['42','43','44'].map(id=>({id,name:'Device '+id,ip:'192.0.2.'+id,groups:['HOMEii'],uncategorized:true,changes:{}}));
  api.mockImplementation(async(path,opts)=>{
    if(path.startsWith('/engine/identity-review')) return {rows, registry_state:'missing'};
    if(path==='/engine/topology') return {nodes:rows};
    if(path==='/engine/discovery/video') return {devices:[],updated:0};
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(await screen.findByText('Identify and classify'));
  await screen.findByText(/No sync received/);
  expect(screen.queryByText('Select matches')).toBeNull();
  fireEvent.click(screen.getByRole('button',{name:/Discover on LAN/}));
  await screen.findByText(/Responded/);
  expect(api.mock.calls.some(([path])=>path==='/engine/identity-review?refresh=true')).toBe(true);
  for(const id of ['42','44']) fireEvent.click(screen.getByRole('checkbox',{name:new RegExp('Device '+id)}));
  fireEvent.click(screen.getByText(/Edit selection · 2/));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.change(await dialog.findByLabelText('New value'),{target:{value:'מצלמות אבטחה'}});
  expect(dialog.queryByText('Device 43')).toBeNull();
  fireEvent.click(dialog.getByText(/Update devices/));
  await dialog.findByText('Done');
  const writes=api.mock.calls.filter(([path])=>path.endsWith('/update'));
  expect(writes.map(([path])=>path)).toEqual(['/engine/hosts/42/update','/engine/hosts/44/update']);
  expect(writes.map(([,opts])=>JSON.parse(opts.body))).toEqual([{category:'מצלמות אבטחה'},{category:'מצלמות אבטחה'}]);
});

it('opens a usable editor on recheck, keeps a draft during video refresh and saves the selected identity', async()=>{
  const original=api.getMockImplementation();
  const device={id:'42',ip:'192.0.2.4',name:'192.0.2.4',groups:['HOMEii'],managed:true,status:'online'};
  let scanned=false;
  api.mockImplementation(async(path,opts)=>{
    if(path.startsWith('/engine/devices')) return {...await original(path,opts),devices:[device]};
    if(path==='/engine/identity-review?focus=42&refresh=true') return {rows:[{...device,changes:{},vendor:'Axis Communications AB',
      estimated:true,candidate:'מצלמות',source:'MAC'}]};
    if(path==='/engine/discovery/video?focus=42'){
      scanned=true;
      return {devices:[]};
    }
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/192.0.2.4/}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByText('Identity'));
  fireEvent.click(dialog.getByText('Identify again'));
  await dialog.findByText(/Axis Communications AB/);
  expect(dialog.getByLabelText('Category').value).toBe('HOMEii');
  fireEvent.change(dialog.getByLabelText('Name'),{target:{value:'מצלמת אינטרקום'}});
  fireEvent.click(dialog.getByRole('button',{name:/Discover on LAN/}));
  await dialog.findByText(/No new response/);
  expect(scanned).toBe(true);
  fireEvent.click(await dialog.findByRole('button',{name:/Use suggestion/}));
  expect(dialog.getByLabelText('Category').value).toBe('מצלמות');
  fireEvent.click(dialog.getByRole('button',{name:'＋ New'}));
  fireEvent.change(dialog.getByLabelText('Category name'),{target:{value:'מצלמות אבטחה'}});
  fireEvent.change(dialog.getByLabelText('Manufacturer'),{target:{value:'Axis'}});
  fireEvent.change(dialog.getByLabelText('Model'),{target:{value:'Test model'}});
  fireEvent.click(dialog.getByRole('button',{name:/Intercom/i}));
  fireEvent.click(dialog.getByRole('button',{name:'Save'}));
  await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull());
  const request=api.mock.calls.find(([url])=>url==='/engine/hosts/42/update');
  expect(JSON.parse(request[1].body)).toEqual({name:'מצלמת אינטרקום',category:'מצלמות אבטחה',icon:'intercom',manufacturer:'Axis',model:'Test model'});
});

it('allows a manual correction after failed identification and retains values on a rejected edit',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    if(path.startsWith('/engine/identity-review')) throw new Error('engine_unreachable');
    if(path==='/engine/hosts/42/update') throw new Error('duplicate_device_name');
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByText('Identity'));
  fireEvent.click(dialog.getByText('Identify again'));
  const field=await dialog.findByLabelText('Name');
  fireEvent.change(field,{target:{value:'Entrance'}});
  fireEvent.click(dialog.getByRole('button',{name:'Save'}));
  await dialog.findByText(/device name is in use/);
  expect(field.value).toBe('Entrance');
});

it('opens video listeners directly, separates existing addresses and switches to manual entry',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>path==='/engine/discovery?video=true' ? {
    video_listeners:{SADP:{listening:true,count:1},ONVIF:{listening:false,count:0}},
    video_monitored:[{id:'42',ip:'192.0.2.4',name:'Lobby',protocol:'SADP'}],
    devices:[{ip:'192.0.2.6',name:'Printer'}]
  } : original(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'ONVIF / SADP'}));
  const dialog=within(screen.getByRole('dialog'));
  expect(await dialog.findByText(/Listening · 1/)).toBeTruthy();
  expect(dialog.queryByText('Printer')).toBeNull();
  fireEvent.click(dialog.getByText(/Monitored addresses/));
  expect(dialog.getByText('Lobby')).toBeTruthy();
  fireEvent.click(dialog.getByText('Manual'));
  expect(dialog.getByLabelText('IP address')).toBeTruthy();
});


it('actively discovers only on request and separates fresh replies from older video announcements',async()=>{
  const original=api.getMockImplementation();
  const calls=[];
  let finish;
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/discovery?video=true') return {
      video_listeners:{ONVIF:{listening:true,count:3},SADP:{listening:true,count:1}},
      devices:['Front','Old'].map((name,i)=>({name,ip:'192.0.2.'+(11+i),video_protocol:'ONVIF'}))
    };
    if(path==='/engine/discovery/video') {
      calls.push(opts);
      return new Promise(resolve=>{finish=resolve;});
    }
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'ONVIF / SADP'}));
  const dialog=within(screen.getByRole('dialog'));
  expect(await dialog.findByText('Old')).toBeTruthy();
  expect(calls).toHaveLength(0);
  fireEvent.click(dialog.getByRole('button',{name:'Active discovery'}));
  expect(dialog.getByText('Waiting for device replies…')).toBeTruthy();
  expect(dialog.getByRole('button',{name:'Searching…'}).closest('fieldset').disabled).toBe(true);
  expect(calls).toEqual([{method:'POST',body:'{}'}]);
  finish({sent:{ONVIF:1,SADP:1},new:1,updated:1,review:0,devices:[
    {ip:'192.0.2.11',protocol:'ONVIF',state:'new'},
    {id:'42',ip:'192.0.2.4',name:'Lobby',protocol:'SADP',manufacturer:'Hikvision',model:'DS-7608NI',state:'updated'}
  ]});
  expect(await dialog.findByText(/Found 2 · New 1 · Updated 1/)).toBeTruthy();
  expect(await dialog.findByText('Front')).toBeTruthy();
  expect(dialog.queryByText('Old')).toBeNull();
  fireEvent.click(dialog.getByText(/Monitored and review/));
  expect(dialog.getByText(/DS-7608NI/)).toBeTruthy();
  fireEvent.click(dialog.getByText('All reports'));
  expect(dialog.getByText('Old')).toBeTruthy();
  expect(calls).toHaveLength(1);
});


it('returns to the filtered review after editing and hides only the parent dialog',async()=>{
  const original=api.getMockImplementation();
  const row={id:'42',ip:'192.0.2.4',name:'Camera',groups:['Cameras'],changes:{}};
  api.mockImplementation(async(path,opts)=>path==='/engine/identity-review'?{rows:[row]}:original(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(await screen.findByText('Identify and classify'));
  fireEvent.change(await screen.findByLabelText('Find identity'),{target:{value:'192.0.2.4'}});
  fireEvent.click(screen.getByRole('checkbox',{name:/Camera/}));
  fireEvent.click(screen.getByRole('button',{name:'Edit'}));
  const editor=within(await screen.findByRole('dialog',{name:'Camera'}));
  expect(screen.getAllByRole('dialog')).toHaveLength(1);
  fireEvent.click(editor.getByRole('button',{name:'Back'}));
  expect(screen.getByLabelText('Find identity').value).toBe('192.0.2.4');
  expect(screen.getByRole('checkbox',{name:/Camera/}).checked).toBe(true);
  fireEvent.keyDown(document,{key:'Escape'});
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('keeps device navigation and editing in expanded mode and closes the dialog before leaving it',async()=>{
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(screen.getByRole('button',{name:'Full screen'}));
  expect(screen.queryByRole('navigation',{name:'Main navigation'})).toBeNull();
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Edit device'));
  fireEvent.keyDown(document,{key:'Escape'});
  expect(screen.queryByRole('dialog')).toBeNull();
  expect(screen.getByRole('button',{name:'Exit full screen'})).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Back'}));
  expect(document.querySelector('main').dataset.view).toBe('control');
  fireEvent.keyDown(document,{key:'Escape'});
  expect(screen.getByRole('navigation',{name:'Main navigation'})).toBeTruthy();
});

it('uses native fullscreen when available and restores navigation on browser exit',async()=>{
  const root=document.documentElement;
  const request=vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(document,'fullscreenEnabled',{configurable:true,value:true});
  Object.defineProperty(root,'requestFullscreen',{configurable:true,value:request});
  try {
    render(<ZabbixWorkspace/>);
    fireEvent.click(await screen.findByRole('button',{name:'Full screen'}));
    expect(request).toHaveBeenCalledTimes(1);
    fireEvent(document,new Event('fullscreenchange'));
    expect(screen.getByRole('button',{name:'Full screen'})).toBeTruthy();
  } finally {
    delete document.fullscreenEnabled;
    delete root.requestFullscreen;
  }
});

it('drills into an exact category and switches the graph window with the device still selected', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    const value = await original(path, options);
    if (path.startsWith('/engine/devices')) value.groups = [{name:'Cameras',online:1,total:1}];
    return value;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Cameras/}));
  await waitFor(()=>expect(api.mock.calls.some(([p])=>p.includes('group=Cameras'))).toBe(true));
  fireEvent.click(await screen.findByRole('button',{name:/Camera\b/}));
  fireEvent.click(screen.getByRole('button',{name:'15 min'}));
  await waitFor(()=>expect(api).toHaveBeenCalledWith('/engine/hosts/42/history?minutes=15'));
});

it('keeps the selected display theme and device layout after loading the workspace again', async () => {
  const { unmount } = render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Setup'}));
  fireEvent.click(screen.getByRole('button',{name:'Appearance'}));
  fireEvent.click(screen.getByRole('button',{name:'Ivory'}));
  fireEvent.click(screen.getByRole('button',{name:'List'}));
  unmount();
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  expect((await screen.findByRole('button',{name:'List'})).getAttribute('aria-pressed')).toBe('true');
  expect(document.documentElement.dataset.theme).toBe('light');
});
it('loads reports from the engine inventory and selected period', async () => {
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:'Reports'}));
  fireEvent.change(screen.getByLabelText('Report period'), {target:{value:'7'}});
  fireEvent.click(await screen.findByRole('button', {name:'Generate report'}));
  await waitFor(()=>expect(api.mock.calls.some(([path])=>path === '/engine/hosts/42/history?days=7')).toBe(true));
});

it('compares a completed calendar month with the one before it', async () => {
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', {name:'Reports'}));
  fireEvent.change(screen.getByLabelText('Report period'), {target:{value:'0'}});
  fireEvent.change(screen.getByLabelText('Report month'), {target:{value:'2024-02'}});
  fireEvent.click(await screen.findByRole('button', {name:'Generate report'}));
  fireEvent.click(await screen.findByRole('button', {name:'Compare previous period'}));
  expect(await screen.findByText('Availability vs. previous period')).toBeTruthy();
  expect(api).toHaveBeenCalledWith('/engine/hosts/42/history?month=2024-02&previous=true');
});

it('keeps device removal disabled until the administrator types the exact address', async () => {
  const original=api.getMockImplementation();
  api.mockImplementation(async (path,options)=>{
    const data=await original(path,options);
    if(path.startsWith('/engine/devices'))data.devices[0].managed=true;
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Edit device'));
  fireEvent.click(screen.getByText('Delete device'));
  const confirm=screen.getByLabelText(/This removes measurement history/);
  const button=screen.getByRole('button',{name:'Permanently delete'});
  fireEvent.change(confirm,{target:{value:'192.0.2.41'}});
  expect(button.disabled).toBe(true);
  fireEvent.change(confirm,{target:{value:'192.0.2.4'}});
  fireEvent.click(button);
  expect(api).toHaveBeenCalledWith('/engine/hosts/42/delete',{method:'POST',body:JSON.stringify({confirm:'192.0.2.4'})});
});

it('saves personal view choices per operator and restores them',async()=>{
  const {unmount}=render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'My view'}));
  fireEvent.change(screen.getByLabelText('Primary device metric'),{target:{value:'loss'}});
  fireEvent.click(screen.getByRole('button',{name:'Save for my account in this browser'}));
  unmount();
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'My view'}));
  expect(screen.getByLabelText('Primary device metric').value).toBe('loss');
});

it('splits a mixed discovery selection into the suggested groups by default', async()=>{
  const original=api.getMockImplementation(), sent=[];
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/discovery')return {devices:['מצלמות','מקליטים'].map((suggested_group,i)=>({
      ip:'192.0.2.'+(i+7),name:'node'+i,suggested_group
    }))};
    if(path==='/engine/hosts'){sent.push(JSON.parse(opts.body));return {id:String(sent.length)};}
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Add device'}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByRole('button',{name:'Discovered'}));
  fireEvent.click(await dialog.findByLabelText('Select page'));
  fireEvent.click(dialog.getByRole('button',{name:'Continue (2)'}));
  fireEvent.click(dialog.getByRole('button',{name:'Monitor 2 devices'}));
  await dialog.findByText('2 devices added');
  expect(sent.map(d=>d.group)).toEqual(['מצלמות','מקליטים']);
});

it('reviews an inferred category before applying it to an existing host', async()=>{
  const original=api.getMockImplementation();
  const row={id:'42',ip:'192.0.2.4',name:'192.0.2.4',groups:['HOMEii'],changes:{name:'cam-01',group:'מצלמות'},source:'DNS',candidate:'מצלמות'};
  api.mockImplementation(async(path,opts)=>path==='/engine/identity-review'?{rows:[row]}:original(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(await screen.findByText('Identify and classify'));
  await screen.findByText(/cam-01/);
  fireEvent.click(screen.getByText(/Apply selected/));
  await waitFor(()=>expect(api.mock.calls.some(([url,opts])=>url==='/engine/hosts/42/update'&&JSON.parse(opts.body).group==='מצלמות')).toBe(true));
});

it('previews compatible v7 settings, requires confirmation and applies preferences to the current desk',async()=>{
  const original=api.getMockImplementation();
  const settings={appearance:{layout:'list',theme:'light'},daily:{enabled:true,retention:3}};
  const file={version:'7.5.4',settings:{default_view:'table'}};
  const requests=[];
  api.mockImplementation(async(path,opts)=>{
    if(path.startsWith('/engine/transfer/')){
      const data=JSON.parse(opts.body);
      requests.push([path,data]);
      if(path.endsWith('/status'))return {daily:settings.daily,files:[]};
      if(path.endsWith('/preview'))return {legacy:true,token:'reviewed',settings,counts:{},rows:[]};
      if(path.endsWith('/restore'))return {saved:0,failed:[],appearance:settings.appearance,backup:'before'};
    }
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Setup'}));
  fireEvent.click(await screen.findByRole('button',{name:'Backup'}));
  await screen.findByLabelText('Daily copies');
  fireEvent.click(screen.getByRole('button',{name:'Settings'}));
  const upload=screen.getByLabelText('Load JSON');
  await waitFor(()=>expect(upload.disabled).toBe(false));
  fireEvent.change(upload,{target:{files:[{size:100,text:async()=>JSON.stringify(file)}]}});
  await screen.findByText(/Version 7 · Only compatible/);
  expect(requests.some(([path])=>path.endsWith('/restore'))).toBe(false);
  fireEvent.click(screen.getByRole('button',{name:'Confirm restore'}));
  await screen.findByText(/Restore complete/);
  const write=requests.find(([path])=>path.endsWith('/restore'));
  expect(write[1]).toMatchObject({package:file,update:false,token:'reviewed'});
  // The preference effects run after React commits the restore confirmation.
  await waitFor(()=>{
    expect(localStorage.getItem('homeii-engine-layout')).toBe('list');
    expect(localStorage.getItem('homeii-engine-theme')).toBe('light');
  });
});

it('adds an identified device manually in a single create request',async()=>{
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Add device'}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.change(dialog.getByPlaceholderText('192.168.1.24'),{target:{value:'192.0.2.60'}});
  fireEvent.click(dialog.getByText('Icon, manufacturer and details'));
  fireEvent.change(dialog.getByLabelText('Icon'),{target:{value:'intercom'}});
  fireEvent.change(dialog.getByLabelText('Manufacturer'),{target:{value:'Axis'}});
  fireEvent.change(dialog.getByLabelText('Model'),{target:{value:'Lab'}});
  fireEvent.change(dialog.getByLabelText('Notes'),{target:{value:'Gate'}});
  fireEvent.click(dialog.getByLabelText('Pin to top'));
  fireEvent.click(dialog.getByRole('button',{name:'Save and monitor'}));
  await dialog.findByText('Device added');
  const calls=api.mock.calls.filter(([path])=>path==='/engine/hosts');
  expect(calls).toHaveLength(1);
  expect(JSON.parse(calls[0][1].body)).toMatchObject({ip:'192.0.2.60',manufacturer:'Axis',model:'Lab',icon:'intercom',notes:'Gate',pinned:true});
});

it('imports Uptime Kuma after review and preserves the paused state and device metadata',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/import-preview')return {rows:[{ip:'192.0.2.88',name:'Door',group:'Gate',location:'',critical:false,labels:{paused:true,notes:'Front'}}],rejected:[]};
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Add device'}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.click(dialog.getByText('Import'));
  fireEvent.change(dialog.getByLabelText(/Version 7 or 8 CSV/),{target:{files:[{size:32,name:'kuma.json',text:async()=>'{"monitorList":[]}'}]}});
  fireEvent.click(await dialog.findByText('Review import'));
  expect(dialog.getByText('Will start paused')).toBeTruthy();
  expect(api.mock.calls.some(([path])=>path==='/engine/hosts')).toBe(false);
  fireEvent.click(dialog.getByRole('button',{name:'Save and monitor'}));
  await dialog.findByText('Device added');
  const write=api.mock.calls.find(([path])=>path==='/engine/hosts');
  expect(JSON.parse(write[1].body)).toMatchObject({ip:'192.0.2.88',group:'Gate',paused:true,notes:'Front'});
});

it('creates a fresh draft from a source device without copying its identity or address',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    const value=await original(path,opts);
    if(path.startsWith('/engine/devices'))Object.assign(value.devices[0],{managed:true,critical:true,location:'Lobby',icon:'dome',manual_identity:{manufacturer:'Axis',model:'M1'},mac:'00:11:22:33:44:55'});
    return value;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Edit device'));
  fireEvent.click(screen.getByText('Add similar device'));
  const dialog=within(screen.getByRole('dialog'));
  expect(dialog.getByLabelText('IP address').value).toBe('');
  expect(dialog.getByLabelText('Device name').value).toBe('');
  expect(dialog.getByLabelText('Category').value).toBe('Cameras');
  fireEvent.click(dialog.getByText('Icon, manufacturer and details'));
  expect(dialog.getByLabelText('Model').value).toBe('M1');
  fireEvent.change(dialog.getByLabelText('IP address'),{target:{value:'192.0.2.29'}});
  fireEvent.click(dialog.getByRole('button',{name:'Save and monitor'}));
  await dialog.findByText('Device added');
  const request=api.mock.calls.find(([path])=>path==='/engine/hosts');
  expect(JSON.parse(request[1].body)).toEqual({ip:'192.0.2.29',name:'',group:'Cameras',icon:'dome',manufacturer:'Axis',model:'M1',critical:true,location:'Lobby'});
});

it('requests the whole selected category and shows how many checks were skipped', async () => {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    if (path === '/engine/categories/check') return { queued: 22, skipped: 3 };
    const data = await original(path, options);
    if (path.startsWith('/engine/devices')) data.groups = [{ name: 'Cameras', total: 25, online: 22 }];
    return data;
  });
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: /Cameras/ }));
  const button = await screen.findByRole('button', { name: 'Check category' });
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
  expect(await screen.findByText('Checks queued · 22 · Skipped 3')).toBeTruthy();
  const [, options] = api.mock.calls.find(([path]) => path === '/engine/categories/check');
  expect(JSON.parse(options.body)).toEqual({ group: 'Cameras' });
});

it('opens discovery when the connection finishes loading after setup opens', async () => {
  const original = api.getMockImplementation();
  let ready;
  const config = new Promise(resolve => { ready = resolve; });
  api.mockImplementation((path, options) => path === '/engine/config' ? config : original(path, options));
  render(<ZabbixWorkspace />);
  fireEvent.click(await screen.findByRole('button', { name: 'Setup' }));
  expect(screen.queryByRole('button', { name: 'Show discovered devices' })).toBeNull();
  ready({ configured: true, active: true });
  expect(await screen.findByRole('button', { name: 'Show discovered devices' })).toBeTruthy();
});

it('opens address history for the selected host and shows an observed move', async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    if(path.startsWith('/engine/timeline?')) return {entries:path.includes('addresses=true')?
      [{seq:8,action:'open',code:'ip_changed',stamp:123,detail:'192.0.2.4 → 192.0.2.5'}]:[]};
    return original(path,options);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Timeline'));
  fireEvent.click(screen.getByText('Address history'));
  expect(await screen.findByText('New address detected')).toBeTruthy();
  expect(api.mock.calls.some(([url])=>url.includes('timeline?host=42&page=1&addresses=true'))).toBe(true);
});

it('restores from the inventory bin using the exact listed host',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>path==='/engine/recycle-bin'?{rows:[{id:'7',ip:'192.0.2.7',name:'Lab 7'}]}:original(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Setup'}));
  fireEvent.click(await screen.findByText('Categories and bin'));
  fireEvent.click(screen.getByText('Recycle bin'));
  fireEvent.click(await screen.findByText('Restore'));
  expect(await screen.findByText('Device restored')).toBeTruthy();
  expect(api).toHaveBeenCalledWith('/engine/recycle-bin/7',{method:'POST',body:JSON.stringify({action:'restore',confirm:'192.0.2.7'})});
});

it('pins each local Alta radio before scanning and explains individual channels',async()=>{
  const initial=api.getMockImplementation();
  const rf={sources:['s'],paired:false};
  const ap={id:'a',kind:'wifi',name:'Roof',ip:'10.0.1.3',ports:[],radios:[{band:2.4,radio:'0',channel:6}],stamp:340};
  const requests=[];
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/network-overview') return {stamp:340,equipment:[{...ap,rf:{...rf}}],clients:[]};
    if(path.startsWith('/engine/network-replay?')) return {samples:[]};
    if(path==='/engine/hosts/a/alta-rf/history') return {now:200000,gap:32400,required:5,min_percent:30,min_gain:12,
      samples:[80000,113600,135200,156800,178400,200000].map((stamp,i)=>({stamp,bands:{
        '2.4':{channel:6,center:2437,width:20,scores:{2437:38+i,2412:5-i,2462:70+i}}}}))};
    if(path!=='/engine/hosts/a/alta-rf') return initial(path,opts);
    const body=JSON.parse(opts.body);requests.push(body);
    if(body.action==='prepare') return {fingerprint:'SHA256:test'};
    Object.assign(rf,{paired:true,stamp:340,tools:['iw'],radios:[{band:2.4,channel:6,method:'passive',width:20,
      decision:'consider',suggested:1,percent:89,compare:1,center:2437,seen:3,allowed:3,channels:[
        {channel:1,count:0,penalty:0,center:2412},{channel:11,count:2,penalty:75,center:2462},
        {channel:6,count:3,penalty:43,current:true,strongest:-54,center:2437}]}]});
    return {state:'ok'};
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Network'}));
  fireEvent.click(await screen.findByRole('button',{name:'Wi-Fi · Roof'}));
  fireEvent.click(screen.getByRole('button',{name:'Connect RF scan'}));
  expect(await screen.findByText(/SHA256:test/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Verify and scan'}));
  expect(await screen.findByText('Consider channel 1')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Channel 1'}));
  expect(screen.getByText(/0 overlapping signals/)).toBeTruthy();
  const chart=within(await screen.findByRole('group',{name:'RF history 2.4 GHz'}));
  expect(chart.getByText('43')).toBeTruthy();
  const slider=chart.getByRole('slider');
  fireEvent.keyDown(slider,{key:'ArrowLeft'});
  expect(chart.getByText('42')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Channel 11'}));
  expect(chart.getByText('74')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'24h'}));
  expect(screen.getByRole('slider').min).toBe('113600');
  fireEvent.click(screen.getByRole('button',{name:'30d'}));
  expect(screen.getByRole('slider').min).toBe('80000');
  fireEvent.click(screen.getByRole('button',{name:'Alerts 1'}));
  fireEvent.click(screen.getByText(/Sustained advantage on channel 1/));
  expect(await screen.findByText('Consider channel 1')).toBeTruthy();
  expect(requests).toHaveLength(2);
  expect(requests[1]).toEqual({action:'scan',expected_ip:ap.ip,switch:'s',fingerprint:'SHA256:test'});
});

it('opens radio health and replays a port loss without assuming that PoE stopped',async()=>{
  const initial=api.getMockImplementation();
  const radio={radio:'1',band:2.4,mhz:2437,channel:6,load:16,clients:2,measured:2,weak:1,median:-65,drops_ps:7};
  const clients=[
    {mac:'00:11:22:33:44:01',name:'First device',paths:[],wifi:[{ap:'a',signal:-50,mhz:2437,drops_ps:1}]},
    {mac:'00:11:22:33:44:02',name:'Second device',paths:[],wifi:[{ap:'a',signal:-80,weak:true,mhz:2437,drops_ps:6}]}
  ];
  const equipment=[
    {id:'s',kind:'switch',name:'Main',ports:[{port:'Port 3',up:1,watts:5}],radios:[],stamp:340},
    {id:'a',kind:'wifi',name:'Roof',ports:[],radios:[radio],stamp:340}
  ];
  const changes=[{stamp:280,host:'s',port:'Port 3',code:'link_down'}];
  const samples=[220,280,340].map(stamp=>({stamp,measured:stamp,status:'online',radios:[],
    link:{up:stamp===280?0:1,watts:5,ap:'a',previous:stamp===280}}));
  api.mockImplementation(async(path,opts)=>path==='/engine/network-overview'?{stamp:340,equipment,clients,changes}:
    path.startsWith('/engine/network-replay?')?{samples:path.includes('host=s')?samples:[{stamp:340,radios:[radio]}]}:initial(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Network'}));
  fireEvent.click(await screen.findByRole('button',{name:'Wi-Fi · Roof'}));
  expect(screen.getByText('Median signal')).toBeTruthy();
  expect(screen.getByText('2437 MHz')).toBeTruthy();
  expect(screen.getByText(/Compare reception near the AP/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:/Most drops per second.*Second device/}));
  fireEvent.click(screen.getByRole('button',{name:'Back to Wi-Fi quality'}));
  fireEvent.click(screen.getByRole('button',{name:'Replay utilization 2.4 GHz'}));
  expect(await screen.findByText('Drops/s · 2.4 GHz')).toBeTruthy();
  fireEvent.click(await screen.findByRole('button',{name:/Link down.*Main/}));
  expect(await screen.findByText(/still supplied power/)).toBeTruthy();
  expect(screen.getByLabelText('Replay port').value).toBe('Port 3');
  const scrub=screen.getByLabelText('Replay time');
  expect(scrub.value).toBe('280');
  fireEvent.click(screen.getByLabelText('Previous sample'));
  expect(scrub.value).toBe('220');
  expect(screen.queryByText(/still supplied power/)).toBeNull();
  fireEvent.keyDown(scrub,{key:'ArrowRight'});
  expect(scrub.value).toBe('280');
  fireEvent.click(screen.getByLabelText('Next sample'));
  expect(scrub.value).toBe('340');
});

it('shows Instant On capabilities and switch-side AP traffic without inventing watts or radio measurements',async()=>{
  const initial=api.getMockImplementation();
  const aruba={family:'Instant On',features:{poe:'SNMP'},snmp:true,read_only:true};
  const route={switch:'s',port:'7',via:'LLDP'};
  const equipment=[
    {id:'s',name:'Office switch',kind:'switch',ip:'10.0.0.2',model:'1960',aruba,stamp:1,radios:[],
      ports:[{port:'7',admin_state:1,up:1,poe_state:3,speed_bps:1e9}]},
    {id:'a',name:'Lobby AP',kind:'wifi',status:'online',model:'AP22',ip:'10.0.0.3',route,ports:[],radios:[],
      aruba:{...aruba,snmp:false,features:{traffic:'LLDP'},uplink:{in_bps:12000,out_bps:65000,poe_state:3}}}
  ];
  api.mockImplementation(async(path,opts)=>path==='/engine/network-overview'?{equipment,clients:[]}:initial(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Network'}));
  fireEvent.click(await screen.findByRole('button',{name:'Lobby AP'}));
  fireEvent.click(screen.getByText(/Local capabilities/));
  expect(screen.getByText('Via switch')).toBeTruthy();
  expect(screen.getByText('Read only')).toBeTruthy();
  expect(screen.getByText(/No direct radio data/)).toBeTruthy();
  expect(screen.getByText('Inbound').parentElement.textContent).toContain('65 Kbps');
  fireEvent.click(screen.getByRole('button',{name:'PoE'}));
  expect(screen.getByText('Delivering power')).toBeTruthy();
  expect(screen.queryByText('0 W')).toBeNull();
});

it('filters observed paths and weak stations without treating unused ports as faults',async()=>{
  const initial=api.getMockImplementation();
  const equipment=[
    {id:'s',kind:'switch',name:'West switch',ip:'10.0.0.2',stamp:1,ports:[
      {port:'Desk',up:1,in_bps:12000,out_bps:65000,speed_bps:1e9},{port:'Free',up:0}],radios:[]},
    {id:'a',kind:'wifi',name:'West AP',ip:'10.0.0.3',stamp:1,ports:[],radios:[
      {radio:'1',band:5,channel:36,load:9,clients:1}]}
  ];
  const clients=[
    {mac:'00:11:22:33:44:55',name:'Printer',paths:[{switch:'s',port:'Desk',via:'FDB'}],wifi:[]},
    {mac:'00:11:22:33:44:66',name:'Sensor',paths:[],wifi:[{ap:'a',signal:-82,weak:true,mhz:5180,tx:12,rx:36}]}
  ];
  api.mockImplementation(async(path,opts)=>path==='/engine/network-overview'?{equipment,clients}:initial(path,opts));
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Network'}));
  fireEvent.click(await screen.findByRole('button',{name:'West AP'}));
  fireEvent.click(screen.getByText(/Channel 36/));
  expect(screen.getByText('Sensor')).toBeTruthy();
  expect(screen.queryByText('Printer')).toBeNull();
  fireEvent.click(screen.getByRole('button',{name:'Map'}));
  fireEvent.click(screen.getByRole('button',{name:/Sensor · -82 dBm/}));
  expect(screen.getByText('12 / 36 Mbps')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Free · Link down'}));
  expect(screen.getByText('Link down')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Alerts 1'}));
  expect(screen.getByText(/0 faults/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:/Weak signal · Sensor/}));
  expect(screen.getByText('-82 dBm')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Connections 2'}));
  expect(screen.getByText('Printer')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Weak signal'}));
  expect(screen.queryByText('Printer')).toBeNull();
  expect(screen.getByText('-82 dBm')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Traffic'}));
  fireEvent.click(screen.getByRole('button',{name:/West switch · Desk/}));
  expect(screen.getByText('Printer')).toBeTruthy();
  expect(screen.queryByText('Sensor')).toBeNull();
  fireEvent.click(screen.getByText('Printer'));
  fireEvent.click(screen.getByRole('button',{name:'Back to list'}));
  expect(screen.getByText('Printer')).toBeTruthy();
  expect(screen.queryByText('Sensor')).toBeNull();
  fireEvent.change(screen.getByRole('searchbox',{name:'Search connections'}),{target:{value:'phone'}});
  expect(screen.queryByText('Printer')).toBeNull();
});

it('shows Alta PoE output by physical port, verifies the host and keeps the existing port name',async()=>{
  const original=api.getMockImplementation();
  const path='/engine/hosts/42/alta-poe';
  const device={id:'42',name:'Core switch',kind:'switch',ip:'10.0.0.2',stamp:1,poe_model:'S8-POE',
    poe_count:4,capacity:60,radios:[],ports:Array.from({length:8},(_,i)=>({port:i===1?'Entry':'Port '+(i+1),slot:i+1,
      poe_slot:i<4?i+1:null,up:i<3?1:0,watts:null}))};
  const config={state:'ready',fingerprint:'SHA256:test',public_key:'ssh-ed25519 example'};
  let ready=false,active=false;
  api.mockImplementation(async(p,opts)=>{
    if(p==='/engine/network-overview') return {equipment:[active?{...device,poe_w:17.5,poe_status:'ok',
      ports:device.ports.map((v,i)=>({...v,watts:[8,2.5,7,0][i]??null}))}:device],clients:[]};
    if(p===path){
      const {action}=JSON.parse(opts.body);
      if(action==='prepare') ready=true;
      if(action==='enable') active=true;
      return active?{...config,state:'enabled'}:ready?config:{state:'new'};
    }
    return original(p,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Network'}));
  fireEvent.click(await screen.findByRole('button',{name:'PoE'}));
  expect(screen.queryByText('0 W')).toBeNull();
  fireEvent.click(await screen.findByText('Prepare SSH key'));
  expect((await screen.findByLabelText('Public key')).value).toBe(config.public_key);
  fireEvent.click(screen.getByText('Verify and enable'));
  expect(await screen.findByText('17.5 W')).toBeTruthy();
  expect(screen.getByText('42.5 W')).toBeTruthy();
  expect(screen.getByText('0 W')).toBeTruthy();
  expect(screen.queryByText('Port 5')).toBeNull();
  expect(api).toHaveBeenCalledWith(path,{method:'POST',body:JSON.stringify({
    action:'enable',expected_ip:device.ip,fingerprint:config.fingerprint})});
  fireEvent.click(screen.getByRole('button',{name:/Entry.*2\.5 W/}));
  expect(screen.getByText('2.5 W')).toBeTruthy();
});

it('shows reported PoE, load and required link failures without a long port list',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>path==='/engine/guard?host=42'?{
    devices:[{id:'42',name:'Core',checks:{},kind:'switch',ports:Array.from({length:24},(_,i)=>({
      port:String(i+1),required:true,up:i?1:0,watts:4,errors:0,load:42,in_bps:4200,out_bps:1200
    }))}],profiles:{switch:[]},fields:{},sources:{}
  }:original(path,opts));
  role='user';
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Services and metrics'));
  expect(await screen.findByText('96 W')).toBeTruthy();
  expect(screen.getByText(/4200|4.2K/)).toBeTruthy();
  fireEvent.click(screen.getByText('Issues · 1'));
  expect(screen.getByTitle('1 · DOWN')).toBeTruthy();
  expect(screen.queryByTitle('2 · UP')).toBeNull();
});

it('enables local monitoring without OIDs and stops it without resending credentials',async()=>{
  const device = {id:'42',managed:true,ip:'192.168.1.20',device_type:'wifi',network_vendor:'Alta Labs'};
  let network;
  api.mockImplementation(async()=>({metrics:[],network}));
  const post = vi.fn(async(_,payload)=>{network={state:payload.network?'pending':'disabled'};});
  const {rerender} = render(<Telemetry device={device} post={post} admin l={(_,en)=>en}/>);
  const toggle = screen.getByRole('button',{name:'Set up monitoring'});
  await waitFor(()=>expect(toggle.disabled).toBe(false));
  fireEvent.click(toggle);
  expect(screen.queryByPlaceholderText('OID')).toBeNull();
  fireEvent.change(screen.getByLabelText('New interfaces only'),{target:{value:'2'}});
  fireEvent.change(screen.getByLabelText(/Read-only community/),{target:{value:'offline-test'}});
  fireEvent.click(screen.getByText('Enable automatic monitoring'));
  await screen.findByText(/Waiting for the first reading/);
  expect(post).toHaveBeenCalledWith('/engine/hosts/42/metrics',expect.objectContaining({
    network:true, expected_ip:device.ip, version:2, community:'offline-test'
  }));
  expect(screen.queryByDisplayValue('offline-test')).toBeNull();
  fireEvent.click(screen.getByText('Manage'));
  fireEvent.click(screen.getByText('Stop automatic collection'));
  expect(await screen.findByText('Automatic monitoring is off')).toBeTruthy();
  expect(post).toHaveBeenLastCalledWith('/engine/hosts/42/metrics',{network:false, expected_ip:device.ip});
  rerender(<Telemetry device={device} post={post} admin={false} l={(_,en)=>en}/>);
  expect(screen.queryByText('Set up monitoring')).toBeNull();
});

it('uses one password only when the operator selects the Alta SNMPv3 profile',async()=>{
  const device={id:'42',ip:'10.1.1.2',managed:true,network_vendor:'Alta Labs',device_type:'switch'};
  api.mockResolvedValue({metrics:[]});
  const post=vi.fn();
  render(<Telemetry device={device} post={post} admin l={(_,en)=>en}/>);
  const toggle=screen.getByRole('button',{name:'Set up monitoring'});
  await waitFor(()=>expect(toggle.disabled).toBe(false));
  fireEvent.click(toggle);
  const select=screen.getByLabelText('New interfaces only');
  expect(select.value).toBe('3');
  fireEvent.change(select,{target:{value:'alta'}});
  expect(screen.queryByLabelText('Privacy passphrase')).toBeNull();
  fireEvent.change(screen.getByLabelText('Read-only user'),{target:{value:'monitor'}});
  fireEvent.change(screen.getByLabelText('Alta SNMPv3 password'),{target:{value:'test-only-password'}});
  fireEvent.click(screen.getByText('Enable automatic monitoring'));
  await waitFor(()=>expect(post).toHaveBeenCalledWith('/engine/hosts/42/metrics',{
    network:true,expected_ip:device.ip,version:3,snmp_profile:'alta',username:'monitor',auth:'test-only-password'
  }));
  expect(screen.queryByDisplayValue('test-only-password')).toBeNull();
});

it('activates SNMP only for the managed LAN devices selected in the bulk editor',async()=>{
  const post=vi.fn(), refresh=vi.fn();
  api.mockResolvedValue({nodes:[{id:'1',ip:'10.0.0.3',name:'Office AP',groups:[],managed:true},
    {id:'2',ip:'10.0.0.4',name:'Core',groups:[],managed:true}]});
  render(<BulkEditor l={(_,en)=>en} post={post} groups={[]} refresh={refresh} setBusy={()=>{}} />);
  fireEvent.click(await screen.findByText('Office AP'));
  fireEvent.change(screen.getByLabelText('Property'),{target:{value:'network'}});
  fireEvent.change(screen.getByLabelText('Read-only user'),{target:{value:'monitor'}});
  fireEvent.change(screen.getByLabelText('Authentication passphrase'),{target:{value:'offline-test'}});
  fireEvent.change(screen.getByLabelText('Privacy passphrase'),{target:{value:'offline-private'}});
  fireEvent.click(screen.getByText(/Update devices/));
  await screen.findByText('Done');
  expect(post).toHaveBeenCalledTimes(1);
  expect(post).toHaveBeenCalledWith('/engine/hosts/1/metrics',expect.objectContaining({
    network:true, expected_ip:'10.0.0.3', version:3, username:'monitor'
  }));
  expect(refresh).toHaveBeenCalledTimes(1);
});

it('shows radio data and a measured link without inventing port power or errors',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>path==='/engine/guard?host=42'?{
    devices:[{id:'42',name:'AP6',checks:{},kind:'wifi',
      radios:[{radio:'1',band:5,channel:'40',load:18,clients:3}],
      ports:[{port:'eth0',up:1,watts:null,errors:null,speed_bps:1000000000}]}],
    profiles:{wifi:[]},fields:{},sources:{}
  }:original(path,opts));
  role='user';
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Camera/}));
  fireEvent.click(screen.getByText('Services and metrics'));
  expect(await screen.findByText('5 GHz')).toBeTruthy();
  expect(screen.getByText('18%')).toBeTruthy();
  expect(screen.getByText('Clients 3')).toBeTruthy();
  expect(screen.getByTitle('eth0 · UP')).toBeTruthy();
  expect(screen.queryByText('0 W')).toBeNull();
  expect(screen.getByText(/Errors\/min —/)).toBeTruthy();
});

it('keeps admin actions in Devices when an installer chooses the operator desk',async()=>{
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'My view'}));
  fireEvent.change(screen.getByLabelText('Workspace'),{target:{value:'operator'}});
  fireEvent.click(screen.getByRole('button',{name:'Save for my account in this browser'}));
  expect(await screen.findByRole('button',{name:'Pending · 0'})).toBeTruthy();
  expect(document.querySelector('main').dataset.desk).toBe('operator');
  expect(screen.queryByRole('button',{name:'Add device'})).toBeNull();
  fireEvent.click(screen.getByRole('button',{name:'Devices'}));
  expect(await screen.findByRole('button',{name:'Add device'})).toBeTruthy();
});

it('generates the fleet SLA for matching devices only and retains the filter on return',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    if(path.endsWith('&summary=true')) return {successes:99,samples:100,coverage:75,availability:99};
    const data=await original(path,options);
    if(path.startsWith('/engine/devices')){
      data.devices.push({...data.devices[0],id:'43',name:'Gate',ip:'192.0.2.5',groups:['Doors']});
      data.total=2;
    }
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Reports'}));
  await screen.findByRole('button',{name:'SLA report · 2'});
  fireEvent.change(screen.getByLabelText('Search devices'),{target:{value:'Camera'}});
  fireEvent.click(await screen.findByRole('button',{name:'SLA report · 1'}));
  expect(await screen.findByText('99.000%')).toBeTruthy();
  expect(screen.getByText(/Coverage · 75%/)).toBeTruthy();
  expect(screen.getByRole('button',{name:'Export SLA CSV'}).disabled).toBe(false);
  expect(api.mock.calls.filter(([path])=>path.endsWith('&summary=true'))).toEqual([['/engine/hosts/42/history?days=1&summary=true']]);
  fireEvent.click(screen.getByRole('button',{name:'Back to reports'}));
  expect(screen.getByLabelText('Search devices').value).toBe('Camera');
});

it('shows HAOS identity immediately on existing IP-only devices and identifies its origin',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await original(path,options);
    if(path.startsWith('/engine/devices')){
      Object.assign(data.devices[0],{local_host:true,name:'192.0.2.4',reported_name:'Home Assistant OS',
        platform:'Home Assistant OS 17.0',machine:'test-board',confidence:'matched',
        field_sources:{reported_name:'host',platform:'host',machine:'host'}});
      data.focused=data.devices[0];
    }
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Home Assistant OS/}));
  expect(await screen.findByText('Home Assistant OS 17.0')).toBeTruthy();
  fireEvent.click(screen.getByRole('button',{name:'Identity'}));
  expect(await screen.findByText('test-board')).toBeTruthy();
  expect(screen.getByText(/Local monitoring host/)).toBeTruthy();
});

it('shows video and recording health independently in the service inventory',async()=>{
  guardData();
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await original(path,options);
    if(path==='/engine/guard')data.devices[0].video_status={stream:'ok',recording:'stale'};
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Security/}));
  fireEvent.click(await screen.findByRole('button',{name:/Video/}));
  expect(await screen.findByText('Stream · OK')).toBeTruthy();
  expect(screen.getByText('Recording · Stale')).toBeTruthy();
});

it('prioritizes a recorder reporting storage issues over generic recording advice',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await original(path,options);
    if(path.startsWith('/engine/devices'))data.service_events=[{id:'guard-1',case_id:1,name:'Lobby',origin:'vms',
      service:'recording_age',label:['הקלטה','Recording age'],since:1,severity:4,hostids:['42'],
      recorder_storage:true,recorder:{id:'43',name:'Recorder',status:'online'},reading:{value:620,unit:'s',limit:300}}];
    return data;
  });
  render(<ZabbixWorkspace/>);
  expect(await screen.findByText(/Recorder storage alert/)).toBeTruthy();
  expect(screen.getByText('620 s')).toBeTruthy();
});

function diagnostics(handler) {
  const original = api.getMockImplementation();
  api.mockImplementation(async (path, options) => {
    if(path!=='/tools/run') return original(path, options);
    const payload=JSON.parse(options.body);
    const tool=payload.tools[0];
    return {tools:{[tool]:handler(tool,payload)}};
  });
}

it('shows every candidate beyond 128, copies a full IP, and explains occupied addresses',async()=>{
  const items=Array.from({length:253},(_,i)=>'192.0.2.'+(i+2));
  diagnostics(()=>({ok:true,network:'192.0.2.0/24',checked:254,available:253,items,
    known:{'192.0.2.1':{name:'Lobby router',source:'monitored',id:'42'}}}));
  const writeText=vi.fn().mockResolvedValue(undefined);
  const old=Object.getOwnPropertyDescriptor(navigator,'clipboard');
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText}});
  try {
    render(<ZabbixWorkspace/>);
    fireEvent.click(await screen.findByRole('button',{name:'Diagnostics'}));
    const field=await screen.findByLabelText('Search addresses');
    fireEvent.change(field,{target:{value:'254'}});
    fireEvent.click(screen.getByLabelText('Copy 192.0.2.254'));
    await screen.findByText(/Copied/);
    expect(writeText).toHaveBeenCalledWith('192.0.2.254');
    fireEvent.click(screen.getByText('Ranges'));
    expect(screen.getByText('192.0.2.2 – 192.0.2.254')).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/192.0.2.1 · Lobby router/));
    expect(screen.getByText('Lobby router · Monitored')).toBeTruthy();
    fireEvent.click(screen.getByText('Lobby router · Monitored'));
    expect(await screen.findByRole('dialog')).toBeTruthy();
  } finally {
    if(old) Object.defineProperty(navigator,'clipboard',old);
    else delete navigator.clipboard;
  }
});

it('does not retain stale address suggestions and handles a full subnet separately',async()=>{
  let attempts=0;
  diagnostics(()=>++attempts===1?{ok:true,items:[],available:0,checked:2,network:'192.0.2.0/30',
    known:{'192.0.2.1':{source:'neighbor'},'192.0.2.2':{source:'host'}}}:{ok:false,error:'inventory_stale'});
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Diagnostics'}));
  await screen.findByText('No candidates in this subnet');
  expect(screen.getByLabelText('Export results to CSV').disabled).toBe(true);
  fireEvent.click(screen.getByLabelText('Refresh addresses'));
  expect(await screen.findByText(/Inventory is stale/)).toBeTruthy();
  expect(screen.queryByLabelText('Address map')).toBeNull();
});

it('calculates subnet boundaries locally and keeps ping results bound to the measured IP',async()=>{
  diagnostics(tool=>tool==='ping'?{status:'healthy',transmitted:4,received:4,loss_pct:0,latency_avg_ms:2.4}:
    {ok:true,network:'192.0.2.0/30',checked:2,available:2,items:['192.0.2.1','192.0.2.2'],known:{}});
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Diagnostics'}));
  await screen.findByLabelText('Copy 192.0.2.2');
  fireEvent.click(screen.getByText('Subnet'));
  expect(screen.getByText('255.255.255.252')).toBeTruthy();
  fireEvent.change(screen.getByLabelText('Prefix length'),{target:{value:'31'}});
  expect(screen.getByText('192.0.2.1')).toBeTruthy();
  expect(api.mock.calls.filter(([path])=>path==='/tools/run')).toHaveLength(1);
  fireEvent.click(screen.getByText('Ping'));
  const input=screen.getByLabelText('Target address');
  fireEvent.change(input,{target:{value:'192.0.2.1'}});
  fireEvent.click(screen.getByText('Run test'));
  await screen.findByText('Response time');
  fireEvent.change(input,{target:{value:'192.0.2.2'}});
  expect(screen.queryByText('Response time')).toBeNull();
});

it('keeps disconnects and moves visible across tabs with working shortcuts and back navigation',async()=>{
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,options)=>{
    const data=await original(path,options);
    if(path.startsWith('/engine/devices')){
      data.moves={count:1,name:'Camera'};
      data.counts.offline=1;
      data.offline_preview=[{id:'57',name:'Garage',ip:'192.0.2.57',last_check:1}];
      data.events=[{id:'1',name:'Camera',diagnosis:{code:'local_path'},severity:1,hostids:['42'],hosts:{'42':'Camera'},since:10},
        {id:'2',name:'Other',severity:5,since:11}];
      data.service_events=[{id:'guard-1',case_id:1,service:'ip_changed',name:'Camera',severity:2,since:12,
        label:['שינוי כתובת IP','IP address changed'],old_ip:'192.0.2.4',new_ip:'192.0.2.8'}];
    }
    return data;
  });
  render(<ZabbixWorkspace/>);
  await screen.findByText('Device disconnected');
  expect(screen.queryByText('Other')).toBeNull();
  fireEvent.click(screen.getByRole('button',{name:'Reports'}));
  const header=within(screen.getByRole('banner'));
  const changed=header.getByRole('button',{name:'IP address changed · 1'});
  const disconnected=header.getByRole('button',{name:'Disconnected · 1'});
  expect(screen.queryByText('192.0.2.4 → 192.0.2.8')).toBeNull();
  fireEvent.click(changed);
  expect(header.getByText('192.0.2.4 → 192.0.2.8')).toBeTruthy();
  fireEvent.keyDown(changed,{key:'Escape'});
  expect(document.activeElement).toBe(changed);
  fireEvent.click(disconnected);
  expect(header.getByText('Garage')).toBeTruthy();
  expect(header.getByText('192.0.2.57')).toBeTruthy();
  expect(screen.getByRole('button',{name:'Reports'}).getAttribute('aria-current')).toBe('page');
  fireEvent.pointerDown(document.body);
  expect(header.queryByText('Garage')).toBeNull();
  fireEvent.click(disconnected);
  fireEvent.click(header.getByText('Garage'));
  expect(await screen.findByRole('dialog',{name:'Garage'})).toBeTruthy();
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button',{name:'Close'}));
  fireEvent.click(disconnected);
  fireEvent.click(header.getByText('All disconnected devices'));
  await waitFor(()=>expect(api.mock.calls.some(([path])=>path.includes('state=offline'))).toBe(true));
  fireEvent.click(screen.getByRole('button',{name:'Back'}));
  expect(screen.getByRole('button',{name:'Reports'}).getAttribute('aria-current')).toBe('page');
  fireEvent.click(screen.getByRole('button',{name:'Options'}));
  expect(screen.getByText('Sign out')).toBeTruthy();
  fireEvent.keyDown(screen.getByText('Sign out'),{key:'Escape'});
  expect(screen.queryByText('Sign out')).toBeNull();
});

it('keeps a failed subnet refresh visible when switching tools and retries the requested network',async()=>{
  const nets=['192.0.2.0/30','198.51.100.0/30'];
  diagnostics((id,body)=> id==='free_ips' && body.network===nets[1] ? {ok:false,error:'inventory_stale'} :
    {ok:true,network:nets[0],networks:nets,checked:2,available:2,items:['192.0.2.1','192.0.2.2'],known:{}});
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Diagnostics'}));
  fireEvent.change(await screen.findByLabelText('Network'),{target:{value:nets[1]}});
  await screen.findByText(/Inventory is stale/);
  fireEvent.click(screen.getByText('DNS'));
  fireEvent.change(screen.getByLabelText('Target address'),{target:{value:'192.0.2.1'}});
  fireEvent.click(screen.getByText('Free addresses'));
  expect(screen.queryByLabelText('Copy 192.0.2.1')).toBeNull();
  fireEvent.click(screen.getByLabelText('Refresh addresses'));
  await screen.findByText(/Inventory is stale/);
  const requests=api.mock.calls.filter(([path])=>path==='/tools/run');
  expect(JSON.parse(requests.at(-1)[1].body).network).toBe(nets[1]);
});

it('keeps lease names and MACs local and refreshes the map with manual exclusions',async()=>{
  let policy;
  diagnostics(()=>({ok:true,network:'192.0.2.0/30',checked:2,available:policy?0:2,
    items:policy?[]:['192.0.2.1','192.0.2.2'],dhcp:policy,
    known:policy?{'192.0.2.1':{source:'gateway'},'192.0.2.2':{source:'lease'}}:{}}));
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    if(path!=='/tools/dhcp')return original(path,opts);
    policy={...JSON.parse(opts.body),revision:Date.now()};
    return {ok:true};
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Diagnostics'}));
  fireEvent.click(await screen.findByText('Set up DHCP'));
  fireEvent.change(screen.getByLabelText('Gateway'),{target:{value:'192.0.2.1'}});
  const table=screen.getByLabelText('Reservations and additional leases');
  fireEvent.change(table,{target:{value:'192.0.2.3'}});
  expect(screen.getByText('Save and refresh map').disabled).toBe(true);
  fireEvent.change(table,{target:{value:'Hostname\tMAC address\tIP\nDoor\t02:00:00:00:00:01\t192.0.2.2'}});
  fireEvent.click(screen.getByText('Save and refresh map'));
  await screen.findByText('No candidates in this subnet');
  expect(policy.leases).toEqual(['192.0.2.2']);
  expect(JSON.stringify(policy)).not.toMatch(/Door|02:00/);
  expect(screen.getByLabelText('192.0.2.2 · Router lease')).toBeTruthy();
});

it('previews a combined CSV but writes only approved edits when update is selected',async()=>{
  const original=api.getMockImplementation();
  const expected={name:'Before',groups:['Old'],ip:'192.0.2.4',mac:''};
  api.mockImplementation(async(path,opts)=>{
    if(path==='/engine/import-preview')return {updates:[{id:'42',ip:expected.ip,expected,name:'After',changes:{name:'After'}}],
      rows:[{name:'Door',ip:'192.0.2.88',group:'Gate',detected:true}],rejected:[]};
    if(path.endsWith('/42/update'))return {ok:true};
    return original(path,opts);
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:'Devices'}));
  fireEvent.click(screen.getByRole('button',{name:'Import CSV'}));
  const dialog=within(screen.getByRole('dialog'));
  fireEvent.change(dialog.getByLabelText(/Version 7 or 8 CSV/),{target:{files:[{size:50,name:'list.csv',text:async()=>'IP,Name\n192.0.2.4,After\n192.0.2.88,Door'}]}});
  fireEvent.click(await dialog.findByText('Update and add'));
  fireEvent.click(dialog.getByText('Review import'));
  expect(dialog.getByText('After')).toBeTruthy();
  expect(dialog.getByText(/Add discovery/)).toBeTruthy();
  fireEvent.click(dialog.getByText('Change selection'));
  fireEvent.click(dialog.getByText(/Update existing/));
  fireEvent.click(dialog.getByText('Review import'));
  expect(api.mock.calls.some(([p])=>p.endsWith('/42/update'))).toBe(false);
  fireEvent.click(dialog.getByText('Apply changes · 1'));
  await dialog.findByText('1 updated · 0 added');
  expect(api.mock.calls.some(([p])=>p==='/engine/hosts')).toBe(false);
  expect(JSON.parse(api.mock.calls.find(([p])=>p.endsWith('/42/update'))[1].body)).toEqual({name:'After',expected,import_match:true});
});

it('requires an explicit decision on a matching Analytics code',async()=>{
  guardData();
  const original=api.getMockImplementation();
  const path='/engine/guard/pair/12345678ABCD';
  api.mockImplementation(async(p,opts)=>{
    if(p===path)return {ok:true};
    const data=await original(p,opts);
    if(p==='/engine/guard')data.pairings=[{id:'12345678ABCD',expires:Date.now()/1000+300,approved:false}];
    return data;
  });
  render(<ZabbixWorkspace/>);
  fireEvent.click(await screen.findByRole('button',{name:/Security/}));
  fireEvent.click(await screen.findByText('Connect sources'));
  expect(await screen.findByText('1234 5678 ABCD')).toBeTruthy();
  expect(api.mock.calls.some(([p])=>p===path)).toBe(false);
  fireEvent.click(screen.getByText('Codes match · Approve'));
  await waitFor(()=>expect(api.mock.calls.some(([p,o])=>p===path&&JSON.parse(o.body).approve)).toBe(true));
});

it('limits header alerts to current, permitted information, including full screen', async()=>{
  role='viewer';
  const original=api.getMockImplementation();
  api.mockImplementation(async(path,opts)=>{
    const data=await original(path,opts);
    if(path.startsWith('/engine/devices')){
      data.counts.offline=105;
      data.offline_preview=[{name:'Lobby',id:'42',ip:'192.0.2.4'}];
      data.moves={count:2,name:'private'};
    }
    return data;
  });
  render(<ZabbixWorkspace/>);
  const top=within(await screen.findByRole('banner'));
  await top.findByRole('button',{name:'Disconnected · 105'});
  expect(top.queryByRole('button',{name:/IP address changed/})).toBeNull();
  fireEvent.click(top.getByRole('button',{name:'Full screen'}));
  fireEvent.click(top.getByRole('button',{name:'Disconnected · 105'}));
  expect(top.getByText('Lobby')).toBeTruthy();
  fireEvent.keyDown(top.getByText('Lobby'),{key:'Escape'});
  expect(top.getByRole('button',{name:'Exit full screen'})).toBeTruthy();
  stale=true;
  fireEvent.click(screen.getByRole('button',{name:'Refresh'}));
  await waitFor(()=>expect(top.queryByRole('button',{name:/Disconnected/})).toBeNull());
});
