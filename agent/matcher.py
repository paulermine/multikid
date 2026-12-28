"""DNS names only. URL paths, queries, window titles and page contents are never collected."""
import ipaddress
import re

LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def normalize_domain(value):
    if not isinstance(value, str) or any(ch in value for ch in '/:@?#'):
        return None
    try:
        domain = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
        ipaddress.ip_address(domain)
        return None  # raw addresses are not activity subjects
    except UnicodeError:
        return None
    except ValueError:
        if len(domain) <= 253 and '.' in domain and all(LABEL.fullmatch(x) for x in domain.split('.')):
            return domain
        return None


def registrable_domain(value):
    domain = normalize_domain(value)
    if not domain:
        return None
    from publicsuffix2 import get_sld
    labels = domain.split('.')
    if labels[-1] in {'example', 'test', 'invalid', 'localhost'}:
        return '.'.join(labels[-2:])
    return get_sld(domain, strict=False) or '.'.join(labels[-2:])


def matches(domain, rule):
    domain, rule = normalize_domain(domain), normalize_domain(rule)
    return bool(domain and rule and (domain == rule or domain.endswith('.' + rule)))
