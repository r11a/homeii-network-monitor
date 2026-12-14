"""Explicit allowlist for service observations supplied by Home Assistant."""

from ipaddress import ip_address
import math
import re


def parse(text):
    result = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        ip, metric, entity = line.split()
        key = (str(ip_address(ip)), metric)
        if (
            not re.fullmatch(r'[a-z_]{1,32}', metric)
            or key in result
            or len(result) >= 400
            or not re.fullmatch(r'(?:binary_sensor|sensor)\.[a-z0-9_]+', entity)
        ):
            raise ValueError
        result[key] = entity
    return result


def rows(mapping, get, now):
    grouped = {}
    for (ip, metric), entity in mapping.items():
        state = get(entity)
        if not state or getattr(state, 'attributes', {}).get('restored'):
            continue
        try:
            value = (
                {'on': 1, 'off': 0}[state.state]
                if entity.startswith('binary_sensor.')
                else float(state.state)
            )
            reported = getattr(state, 'last_reported', None) or getattr(state, 'last_updated', None)
            stamp = int(reported.timestamp()) if reported else now
            if math.isfinite(value) and 0 <= now - stamp <= 300:
                grouped.setdefault((ip, stamp), {})[metric] = value
        except (KeyError, ValueError, TypeError):
            continue
    return [{'ip': ip, 'stamp': stamp, 'values': values} for (ip, stamp), values in grouped.items()]
