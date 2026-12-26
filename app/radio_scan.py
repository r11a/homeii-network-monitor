"""Passive RF observations. No interface changes, SSIDs, BSSIDs or client identifiers."""
import re

# Only AP interfaces reported by the driver. A single scan for each physical radio.
# Filter on the AP before transfer. Even diagnostic responses exclude identifiers.
SCAN = r"""
export LC_ALL=C
if ! command -v iw >/dev/null 2>&1; then exit 0; fi
iw phy 2>/dev/null | awk '/^Wiphy phy[0-9]+$/ {p=$2} /\* [0-9]+ MHz \[[0-9]+\]/ {print "ALLOW",p,$0}'
iw dev 2>/dev/null | awk '
  /^phy#/ {phy=$1; sub(/#/, "", phy)}
  $1=="Interface" {iface=$2; ap=0}
  $1=="type" && $2=="AP" {ap=1}
  $1=="channel" && ap && iface~/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/ && phy~/^phy[0-9]+$/ && !seen[phy]++ {
      print phy,iface,$0
  }' | while read -r phy iface line; do
    echo RADIO "$phy" "$line"
    iw dev "$iface" survey dump 2>/dev/null | awk '/frequency:|noise:|channel active time:|channel busy time:/ {print $0}'
    {
      iw dev "$iface" scan passive 2>/dev/null
      rc=$?
      echo RESULT "$rc"
      if [ "$rc" -ne 0 ]; then iw dev "$iface" scan dump 2>/dev/null; fi
    } | awk '/^RESULT [0-9]+$/ {print $0}
        /^BSS [0-9a-fA-F][0-9a-fA-F]:/ {print "CELL"}
        /^[ \t]*(freq:|signal:|last seen:|\* channel width:|\* center freq segment [01]:|\* secondary channel offset:)/ {print $0}'
done
exit 0
"""


def _num(text, pattern):
    m = re.search(pattern, text)
    return int(m[1]) if m else None


def band(f):
    return 2.4 if 2412 <= f <= 2484 else 5 if 5000 < f < 5925 else 6 if 5955 <= f <= 7115 else None


def channel(f):
    if f == 2484:
        return 14
    return (f - {2.4:2407, 5:5000, 6:5950}[band(f)]) // 5


def _cells(text, live):
    for row in text.split('\nCELL\n')[1:]:
        freq = _num(row, r'(?m)^\s*freq:\s*(\d{4})\b')
        signal = _num(row, r'(?m)^\s*signal:\s*(-\d{1,3})(?:\.\d+)? dBm')
        age = _num(row, r'last seen:\s*(\d+) ms ago')
        if (not freq or not band(freq) or signal is None or signal < -120 or
                (age is not None and age > 90000) or (not live and age is None)):
            continue
        width = _num(row, r'channel width:\s*\d+ \((80|160) MHz')
        center = _num(row, r'center freq segment [01]:\s*(\d+)')
        offset = re.search(r'secondary channel offset:\s*(above|below)', row)
        if width and center and abs(channel(freq)-center)*5 < width/2:
            freq += (center-channel(freq))*5
        elif offset:
            freq += 10 if offset[1] == 'above' else -10
            width = 40
        else:
            width = 20
        yield freq, width, signal


def _blocks(b):
    if b == 2.4:
        return [[2412], [2437], [2462]]
    if b == 5:
        # Some AP6 builds omit radar flags in iw phy. Require BOTH a conservative
        # non-DFS block and the device's own permission for each subchannel.
        return [list(range(5180,5260,20)),list(range(5745,5825,20)),[5825]]
    return [list(range(f, f+80, 20)) for f in range(5955,7116,80)]


def _ranking(b, allowed, cells, width, center, current):
    """Compare whole channel blocks at equal width. A relative penalty, not airtime or throughput."""
    if not cells or width not in (20,40,80) or not center or (b == 2.4 and width != 20):
        return []
    result = []
    n = width//20
    for group in _blocks(b):
        for i in range(0,len(group),n):
            block = group[i:i+n]
            if len(block)!=n or not set(block).issubset(allowed):
                continue
            mid = sum(block)//n
            overlaps = [(s, min(w,width,(width+w)/2-abs(mid-f))/min(w,width)) for f,w,s in cells
                        if abs(mid-f) < (width+w)/2]
            score = sum(max(1, min(60, s+95))*overlap for s,overlap in overlaps)
            same = mid == center and current in block
            result.append({'channel':channel(current if same else block[0]), 'center':mid,
                           'current':same, 'count':len(overlaps),
                           'strongest':max((s for s,_ in overlaps),default=None), 'penalty':round(score,1)})
    return result


def parse(output):
    allowed = {}
    for line in output.splitlines():
        m = re.match(r'ALLOW (phy\d+)\s+\*\s+(\d{4}) MHz \[\d+\]',line)
        if m and not re.search('disabled|no IR|radar|DFS|passive|indoor only|no (?:80|40)MHz',line,re.I):
            allowed.setdefault(m[1],set()).add(int(m[2]))
    radios = []
    for block in re.split(r'(?m)^RADIO ',output)[1:9]:
        m = re.match(r'(phy\d+)\s+channel (\d+) \((\d+) MHz\)',block)
        if not m:
            continue
        phy, current = m[1],int(m[3])
        b = band(current)
        if not b or channel(current)!=int(m[2]):
            continue
        line = block.splitlines()[0]
        width = _num(line,r'width: (\d+) MHz')
        center = _num(line,r'center1: (\d+) MHz') or (current if width==20 else None)
        rc = _num(block, r'(?m)^RESULT (\d+)$')
        cells = [c for c in _cells(block,rc==0) if band(c[0])==b]
        noise = None
        for survey in block.split('frequency:')[1:]:
            if survey.strip().startswith(str(current)+' MHz'):
                noise = _num(survey,r'noise:\s*(-\d+) dBm')
        radios.append({'band':b, 'channel':int(m[2]), 'width':width, 'center':center, 'noise':noise,
                       'method':'passive' if rc==0 else 'cache', 'seen':len(cells),
                       'allowed':len([f for f in allowed.get(phy,()) if band(f)==b]),
                       'channels':_ranking(b,allowed.get(phy,set()),cells,width,center,current)})
    return {'radios':radios}


def comparable(radio):
    """Recheck saved observations too, including samples collected before the DFS filter."""
    width = radio.get('width')
    if width not in (20,40,80):
        return []
    n = width//20
    centers = {sum(block[i:i+n])//n for block in _blocks(radio['band'])
               for i in range(0,len(block)-n+1,n)}
    return [c for c in radio['channels'] if c['center'] in centers]


def recommend(radio, other_radios):
    """Stay on the existing block unless the scan shows a meaningful improvement."""
    candidates = comparable(radio)
    base = next((c for c in candidates if c['current']),None)
    if not base or len(candidates)<2 or radio['method']!='passive':
        return {'decision':'insufficient'}
    def conflict(row):
        return any(r['band']==radio['band'] and r.get('center') and r.get('width') and
                   abs(row['center']-r['center'])<(radio['width']+r['width'])/2 for r in other_radios)
    choices = [c for c in candidates if not conflict(c) or c['current']]
    best = min(choices,key=lambda c:(c['penalty'],not c['current'],c['channel']))
    change = base['penalty']-best['penalty'] >= max(12,base['penalty']*.3)
    return {'decision':'consider' if change else 'keep', 'overlap':conflict(base),
            'suggested':best['channel'] if change else base['channel']}


def plan(equipment):
    """Reserve a proposed block only once, giving the largest measured improvement priority."""
    radios = [(d['id'],r) for d in equipment for r in d.get('rf',{}).get('radios',[])]
    active = [(host,r) for host,r in radios if not r['stale']]
    reserved = []
    def choice(host, r):
        return recommend(r,[other for peer,other in active if peer!=host]+reserved)
    def priority(item):
        host,r = item
        pick = choice(host,r)
        gain = 0
        if pick['decision']=='consider':
            gain = (next(c['penalty'] for c in r['channels'] if c['current']) -
                    next(c['penalty'] for c in r['channels'] if c['channel']==pick['suggested']))
        return -gain,host
    for _,r in radios:
        r['channels'] = comparable(r)
        if r['stale']:
            r['decision'] = 'stale'
    for host,r in sorted(active,key=priority):
        r.update(choice(host,r))
        if r['decision']=='consider':
            target = next(c for c in r['channels'] if c['channel']==r['suggested'])
            reserved.append({'center':target['center'],'width':r['width'],'band':r['band']})
