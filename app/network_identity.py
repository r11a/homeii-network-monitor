"""Local network equipment evidence. Operator labels and IP addresses are not model hints."""
import re

from .device_identity import TYPES, clean


# HPE ordering codes from chassis inventory or LLDP, including regional AP variants.
INSTANT_SKUS = {
    '1840': ('S5E26A','S5E27A','S5E28A','S5E29A','S5E30A','S5E31A'),
    '1940': ('S4A30A','S4A31A','S4A32A','S4A33A','S4A34A','S4A35A','S4A36A'),
    'AP22': ('R4W01A','R4W02A','R4W03A','R4W04A','R4W05A','S0G23A'),
    'AP22D': ('S1U75A','S1U76A','S1U79A'),
    'AP25': ('R9B27A','R9B28A','R9B31A'),
    'AP27': ('S1T36A','S1T37A'),
    'AP32': ('S1T22A','S1T23A','S1T26A'),
}
INSTANT_MODELS = {sku:model for model, skus in INSTANT_SKUS.items() for sku in skus}
INSTANT_SWITCHES = ('1830','1840','1930','1940','1960')
INSTANT_AP = ('AP11','AP11D','AP12','AP15','AP17','AP21','AP22','AP22D','AP25','AP27','AP32')


def aruba_family(model):
    if model in INSTANT_SWITCHES or model in INSTANT_AP:
        return 'Instant On'
    if model.startswith('CX '):
        return 'CX'
    return 'Aruba'


def brand(text):
    if re.search(r'\baruba(?:networks|os)?\b|\binstant[ -]?on\b|\baos[- ]cx\b', text, re.I):
        return 'Aruba'
    if re.search(r'\balta[ -]?(?:labs?|networks)\b|\bsound[ -]?vision technologies\b', text, re.I):
        return 'Alta Labs'
    return ''


def identify(text, vendor=''):
    """Model tokens need context. AP6, S8 and 1930 alone are ambiguous."""
    text = text.replace('_', ' ')
    maker = brand(text) or brand(vendor)
    models = {INSTANT_MODELS[token] for token in re.findall(r'\b[A-Z0-9]{6}\b', text.upper())
              if token in INSTANT_MODELS}
    if len(models)==1 and maker != 'Alta Labs':
        model = models.pop()
        return 'Aruba', model, 'wifi' if model.startswith('AP') else 'switch'
    sku = re.search(r'\bJL(68[0-6]|80[5-9]|81[0-5])[AB]\b', text, re.I)
    if sku and maker != 'Alta Labs':
        return 'Aruba', {'68':'1930','80':'1960','81':'1830'}[sku[1][:2]], 'switch'
    alta = re.search(r'\b(S(?:8|12|16|24|48))[- ]?(A?POE)\b|\bAP[- ]?6[- ]?PRO(?:[- ]?OUTDOOR)?\b', text, re.I)
    if alta and not maker and not vendor:
        maker = 'Alta Labs'
    if not maker and re.search(r'\balta\b', text, re.I) and re.search(r'\b(?:AP[- ]?6|S(?:8|12|16|24|48))\b', text, re.I):
        maker = 'Alta Labs'
    if not maker and re.search(r'\b(?:HPE|Hewlett[ -]Packard(?: Enterprise)?)\b', vendor + ' ' + text, re.I):
        if re.search(r'\b(?:18[34]0|19[346]0|CX[- ]?\d{4}|AP[- ]?(?:11D?|12|15|17|21|22D?|25|27|32))\b', text, re.I):
            maker = 'Aruba'
    if maker == 'Alta Labs':
        # DHCP often removes spaces from Alta device names (e.g. OfficeAP, CoreSwitch-2).
        text = re.sub(r'(?<=[a-z0-9])(?=Switch\b|AP\b)', ' ', text)
        if alta:
            if alta[1]:
                return maker, (alta[1] + '-' + alta[2]).upper(), 'switch'
            return maker, 'AP6-Pro' + ('-Outdoor' if 'outdoor' in alta[0].lower() else ''), 'wifi'
        match = re.search(r'\b(S(?:8|12|16|24|48)|AP[- ]?6)\b', text, re.I)
        if match:
            return maker, re.sub('[- ]', '', match[1].upper()), 'wifi' if match[1][0].lower() == 'a' else 'switch'
    if maker == 'Aruba':
        match = re.search(r'\b(?:I?AP)[- ]?(11D?|12|15|17|21|22D?|25|27|32|\d{3}[A-Z]?)\b', text, re.I)
        if match:
            return maker, 'AP' + match[1].upper(), 'wifi'
        match = re.search(r'\b(18[34]0|19[346]0)\b|\b(?:CX[- ]?)?((?:41|60|61|62|63|64|81|83|84|93)\d{2}[A-Z]?|10000)\b', text, re.I)
        if match and (match[1] or re.search(r'\bcx\b|cx\d', text, re.I)):
            return maker, match[1] or 'CX ' + match[2].upper(), 'switch'
    if maker and re.search(r'\b(?:switch|aos[- ]cx|cx)\b', text, re.I):
        return maker, '', 'switch'
    if maker and re.search(r'\b(?:access point|instant ap|iap|ap)\b', text, re.I):
        return maker, '', 'wifi'
    return maker, '', ''


def enrich_network(device, reading=None, link=None, *, hotspot=False):
    """Add evidence only when compatible with stronger inventory, before display overrides."""
    d = device
    if d.get('identity_changed') or d.get('video_conflict') or d.get('local_host'):
        return d
    vendor = d.get('manufacturer') or d.get('vendor', '')
    if link and not d.get('switch') and not d.get('port') and d.get('ip') != link['switch']:
        d.update(switch=link['switch'], port=link['port'])
        d['field_sources'].update(switch=link['via'], port=link['via'])
    if d.get('device_type') in ('camera','recorder') or (
            d.get('type') and d.get('device_type') not in ('wifi', 'switch', 'network')):
        return d
    sources = d['field_sources']
    report = reading or {}
    local_name = clean(report.get('name')) or clean((link or {}).get('name'))
    clues = ' '.join([d.get('model', ''), report.get('description', ''), local_name,
                      (link or {}).get('description', ''), d.get('suggested_name', ''), d.get('hostname', '')])
    maker, model, kind = identify(clues, vendor)
    if not maker or (brand(vendor) and brand(vendor) != maker):
        return d
    if d.get('manufacturer') and not brand(vendor) and not re.search(r'HPE|Hewlett[ -]Packard', vendor, re.I):
        return d
    source = 'SNMP' if report.get('description') or report.get('name') else (
        'LLDP' if link and (local_name or link.get('description')) else 'network_hint')
    if not kind:
        kind = d.get('device_type') if d.get('device_type') in ('switch', 'wifi') else ''
    if not kind and hotspot and maker == 'Alta Labs' and not d.get('device_type') and not d.get('model'):
        kind, source = 'wifi', 'network_hint'
    d['network_vendor'] = maker
    if maker == 'Aruba':
        d['aruba_family'] = aruba_family(model or d.get('model') or '')
        if report.get('instant_ap'):
            d['aruba_family'] = 'Instant'
    if not kind:
        if not d.get('suggested_group'):
            d['review_group'] = TYPES['network'][0]
        return d
    for key, value in (('manufacturer', maker), ('model', model), ('firmware', report.get('firmware'))):
        if value and not d.get(key):
            d[key], sources[key] = value, source
            if key == 'manufacturer' and source == 'network_hint':
                d['manufacturer_inferred'] = True
    if local_name and local_name != d['ip'] and not d.get('suggested_name'):
        d['reported_name'] = d['suggested_name'] = local_name
        sources['reported_name'] = source
    d.update(device_type=kind, suggested_group=TYPES[kind][0], type_inferred=True, review_group='')
    if source not in d['identity_sources']:
        d['identity_sources'].append(source)
    return d
