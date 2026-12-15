#!/usr/bin/env python3
"""Inspect domain inventory using DNS and ordinary HTTP responses."""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import csv
from datetime import datetime, timezone
import fcntl
import functools
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from typing import NamedTuple
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen

try:
    import dns.exception
    import dns.rdatatype
    import dns.resolver
except ModuleNotFoundError:
    dns = None



EDGE = ('edgekey.net', 'edgesuite.net', 'akamaized.net', 'akamaiedge.net', 'akamai.net')


STAGING = ('edgekey-staging.net', 'edgesuite-staging.net', 'akamaiedge-staging.net', 'akamaized-staging.net')


RDAP_SLOTS = threading.BoundedSemaphore(4)


def suffix(host, domains):
    host = host.lower().rstrip('.')
    return any(host == d or host.endswith('.' + d) for d in domains)


def public(ip):
    a = ipaddress.ip_address(ip)
    return a.is_global and not a.is_multicast and not a.is_reserved


def resolver(timeout, nameserver=None):
    r = dns.resolver.Resolver()
    if nameserver:
        r.nameservers = [nameserver]
    r.timeout = min(timeout, 3)
    r.lifetime = timeout
    return r


def dns_lookup(host, r):
    ips = {'A': [], 'AAAA': []}
    cnames, status, errors = [], {}, []
    for kind in ('A', 'AAAA'):
        try:
            ans = r.resolve(host + '.', kind, search=False, raise_on_no_answer=False)
            # The full response normally includes every CNAME traversed by the recursive resolver.
            # Preserve owner -> target, rather than attributing unrelated additional records.
            mapping = {}
            for rrset in ans.response.answer:
                if rrset.rdtype == dns.rdatatype.CNAME:
                    mapping[str(rrset.name).lower().rstrip('.')] = str(rrset[0].target).lower().rstrip('.')
            current, seen = host, set()
            while current in mapping and current not in seen:
                seen.add(current)
                target = mapping[current]
                pair = (current, target)
                if pair not in cnames:
                    cnames.append(pair)
                current = target
            if ans.rrset is not None:
                ips[kind] = sorted({x.address for x in ans}, key=ipaddress.ip_address)
            status[kind] = 'OK' if ips[kind] else 'NODATA'
        except dns.resolver.NXDOMAIN as e:
            status[kind] = 'NXDOMAIN'
            # Preserve aliases in NXDOMAIN responses (e.g. dangling CNAMEs).
            for response in e.responses().values():
                mapping = {str(rr.name).lower().rstrip('.'): str(rr[0].target).lower().rstrip('.')
                           for rr in response.answer if rr.rdtype == dns.rdatatype.CNAME}
                current, seen = host, set()
                while current in mapping and current not in seen:
                    seen.add(current)
                    target = mapping[current]
                    if (current, target) not in cnames:
                        cnames.append((current, target))
                    current = target
        except (dns.exception.DNSException, OSError) as e:
            status[kind] = 'ERROR'
            errors.append(f'DNS {kind}: {type(e).__name__}: {e}')
    # Independently follow CNAMEs; some resolvers return only a partial chain.
    current, seen = host, set()
    status['CNAME'] = 'OK'
    for _ in range(24):
        if current in seen:
            status['CNAME'] = 'ERROR'
            errors.append(f'CNAME loop at {current}')
            break
        seen.add(current)
        try:
            ans = r.resolve(current + '.', 'CNAME', search=False,
                            raise_on_no_answer=False)
            if ans.rrset is None:
                break
            target = str(ans.rrset[0].target).lower().rstrip('.')
            if (current, target) not in cnames:
                cnames.append((current, target))
            current = target
        except dns.resolver.NoAnswer:
            break
        except dns.resolver.NXDOMAIN:
            status['CNAME'] = 'NXDOMAIN'
            break
        except (dns.exception.DNSException, OSError) as e:
            status['CNAME'] = 'ERROR'
            errors.append(f'CNAME {current}: {type(e).__name__}: {e}')
            break
    else:
        status['CNAME'] = 'ERROR'
        errors.append('CNAME traversal exceeded 24 hops')
    # If the explicit walk supplied a terminal alias but original address lookups
    # were incomplete, resolve the terminal name as a fallback.
    if current != host and status['CNAME'] == 'OK':
        for kind in ('A', 'AAAA'):
            if ips[kind] or status[kind] == 'NODATA':
                continue
            try:
                ans = r.resolve(current + '.', kind, search=False, raise_on_no_answer=False)
                if ans.rrset is not None:
                    ips[kind] = sorted({x.address for x in ans}, key=ipaddress.ip_address)
                    status[kind] = 'OK_TERMINAL_FALLBACK'
            except (dns.exception.DNSException, OSError) as e:
                errors.append(f'DNS fallback {kind}: {type(e).__name__}: {e}')
    return ips, cnames, status, errors


@functools.lru_cache(maxsize=32768)
def ptr_lookup(ip, timeout, nameserver):
    try:
        r = resolver(timeout, nameserver)
        answer = r.resolve(ipaddress.ip_address(ip).reverse_pointer + '.', 'PTR', search=False)
        return sorted({str(x.target).lower().rstrip('.') for x in answer}), ''
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], ''
    except (dns.exception.DNSException, OSError) as e:
        return [], f'PTR {ip}: {type(e).__name__}: {e}'


@functools.lru_cache(maxsize=32768)
def asn_lookup(ip, timeout, nameserver):
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        q = '.'.join(reversed(ip.split('.'))) + '.origin.asn.cymru.com.'
    else:
        q = '.'.join(reversed(a.exploded.replace(':', ''))) + '.origin6.asn.cymru.com.'
    try:
        r = resolver(timeout, nameserver)
        result = set()
        for record in r.resolve(q, 'TXT', search=False):
            value = b''.join(record.strings).decode('ascii', 'replace')
            result.update(int(x) for x in value.split('|')[0].split() if x.isdigit())
        return sorted(result), '' if result else f'ASN {ip}: no numeric origin ASN'
    except (dns.exception.DNSException, OSError) as e:
        return [], f'ASN {ip}: {type(e).__name__}: {e}'


def rdap_details(data):
    # Use network registration and registrant organization, not abuse/tech contacts.
    out = {k: str(data.get(k, '')) for k in ('name', 'handle', 'startAddress', 'endAddress')}
    owners = set()
    for entity in data.get('entities', []):
        if 'registrant' not in entity.get('roles', []):
            continue
        vcard = entity.get('vcardArray', [])
        if len(vcard) != 2:
            continue
        for entry in vcard[1]:
            if len(entry) >= 4 and entry[0] in ('fn', 'org'):
                val = entry[3]
                owners.add(' '.join(map(str, val)) if isinstance(val, list) else str(val))
    out['registrants'] = sorted(owners)
    return out


@functools.lru_cache(maxsize=32768)
def rdap_lookup(ip, timeout):
    try:
        req = Request('https://rdap-bootstrap.arin.net/bootstrap/ip/' + ip,
                      headers={'Accept': 'application/rdap+json',
                               'User-Agent': 'SiteProbe/1.0'})
        with RDAP_SLOTS, urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read(2_000_001))
        if data.get('objectClassName') != 'ip network':
            raise ValueError('RDAP response is not an IP network')
        info = rdap_details(data)
        addr = ipaddress.ip_address(ip)
        if not ipaddress.ip_address(info['startAddress']) <= addr <= ipaddress.ip_address(info['endAddress']):
            raise ValueError('RDAP allocation does not contain queried IP')
        return info, ''
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
        return {}, f'RDAP {ip}: {type(e).__name__}: {e}'


def http_signals(probes):
    strong, weak, other = set(), set(), set()
    for p in probes:
        h = p.get('headers', {})
        if not h and not p.get('cookie_names'):
            continue
        tag = f"{p['scheme']}@{p['ip']}"
        if 'akamaighost' in h.get('server', '').lower():
            strong.add(f'{tag}: Server=AkamaiGHost')
        for key in ('x-akamai-request-id', 'akamai-grn', 'akamai-cache-status',
                    'x-akamai-transformed', 'x-akamai-session-info'):
            if h.get(key):
                strong.add(f'{tag}: {key}')
        for key in ('x-cache', 'x-cache-remote'):
            if re.search(r'\bTCP_(?:HIT|MISS|MEM_HIT|REFRESH_HIT|REFRESH_MISS|NEGATIVE_HIT)\b',
                         h.get(key, ''), re.I) and re.search(r'\bfrom\s+a\d+(?:-\d+)+\.', h.get(key, ''), re.I):
                strong.add(f'{tag}: Akamai-style {key}')
        names = set(p.get('cookie_names', [])) & {'_abck', 'ak_bmsc', 'bm_sz', 'bm_sv', 'bm_mi', 'bm_lso'}
        if names:
            weak.add(f'{tag}: bot-cookie names {",".join(sorted(names))}')
        if re.search(r'\bak_(?:p|r|c|t|m|a|b)\b', h.get('server-timing', ''), re.I):
            weak.add(f'{tag}: Akamai-style Server-Timing')
        if h.get('cf-ray') or 'cloudflare' in h.get('server', '').lower():
            other.add(f'{tag}: Cloudflare HTTP')
        if h.get('x-amz-cf-id') or 'cloudfront' in h.get('via', '').lower():
            other.add(f'{tag}: CloudFront HTTP')
        if h.get('x-azure-ref'):
            other.add(f'{tag}: Azure edge HTTP')
    return sorted(strong), sorted(weak), sorted(other)


EDGE_SUFFIXES = {
    'Cloudflare': ('cdn.cloudflare.net',),
    'CloudFront': ('cloudfront.net',),
    'Fastly': ('fastly.net', 'fastlylb.net'),
    'Azure edge': ('azureedge.net', 'azurefd.net'),
    'Imperva': ('incapdns.net',),
}
ELB_HOSTNAME = re.compile(
    r'(?:dualstack\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)?\.elb(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\.cn)?',
    re.IGNORECASE,
)
CACHE_HEADERS = {
    'cache-status', 'age', 'x-cache', 'x-cache-remote', 'akamai-cache-status',
    'cf-cache-status', 'x-sucuri-cache',
}
HEADERS = CACHE_HEADERS | {
    'server', 'via', 'server-timing', 'location',
    'x-powered-by', 'x-generator', 'x-aspnet-version', 'x-aspnetmvc-version',
    'akamai-grn', 'cf-ray', 'cf-mitigated', 'x-amz-cf-id',
    'x-served-by', 'x-fastly-request-id', 'x-azure-ref', 'x-akamai-transformed',
    'x-akamai-request-id', 'x-akamai-session-info', 'x-sucuri-id',
    'x-sucuri-block', 'x-amzn-waf-action', 'x-blocked-by-waf', 'x-iinfo',
    'strict-transport-security', 'content-type',
}
LEGACY_CSV_FIELDS = (
    'input', 'source', 'line', 'url', 'hostname', 'initial_cname_chain', 'initial_ipv4',
    'initial_ipv6', 'final_url', 'http_status', 'remote_ip', 'final_server',
    'outcome', 'redirects_followed', 'akamai', 'edge_providers',
    'waf_observation', 'waf_products', 'security_services', 'checked_utc', 'duration_s', 'settings',
    'errors', 'hops',
)
PREVIOUS_CSV_FIELDS = LEGACY_CSV_FIELDS + (
    'final_http_version', 'final_dns_ms', 'final_connect_ms', 'final_tls_handshake_ms',
    'final_ttfb_ms', 'final_transfer_ms', 'final_cache_status', 'final_cache_age_s',
    'final_vendor_cache', 'final_tls', 'final_cert_issuer', 'final_cert_expires_utc',
    'final_cert_days_remaining', 'final_cert_sha256', 'comparison_status',
    'baseline_checked_utc', 'changes',
)
CSV_FIELDS = PREVIOUS_CSV_FIELDS + ('final_cert_cn',)
REDIRECTS = {301, 302, 303, 307, 308}
INVALID_HOST_LABEL = re.compile(r'[^a-z0-9-]|^-|-$')
DNS_CACHE = None


class Target(NamedTuple):
    value: str
    source: str
    line: int


def redact_userinfo(value):
    return re.sub(r'^((?:[a-z][a-z0-9+.-]*:)?//)?[^/?#]*@',
                  lambda match: (match[1] or '') + '[redacted]@', value, flags=re.I)


def normalize(value):
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError('URL contains a control character')
    if not re.match(r'^[a-z][a-z0-9+.-]*://', value, re.I):
        try:
            literal = ipaddress.ip_address(value)
        except ValueError:
            literal = None
        if literal is not None and literal.version == 6:
            value = f'[{value}]'
        value = 'https://' + value
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise ValueError('Expected an HTTP(S) URL or a hostname')
    if parts.username is not None or parts.password is not None:
        raise ValueError('URL contains credentials')
    host = parts.hostname.rstrip('.').encode('idna').decode('ascii').lower()
    if '%' in host:
        raise ValueError('Invalid hostname')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(
            not 1 <= len(label) <= 63 or INVALID_HOST_LABEL.search(label)
            for label in host.split('.')
        ):
            raise ValueError('Invalid hostname') from None
        authority = host
    else:
        authority = f'[{ip}]' if ip.version == 6 else str(ip)
    port = parts.port
    if port == 0:
        raise ValueError('Invalid port')
    if port is not None and (parts.scheme, port) not in {('https', 443), ('http', 80)}:
        authority += f':{port}'
    path = quote(parts.path or '/', safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
    return urlunsplit((parts.scheme, authority, path, query, ''))


def base_domain_guess(host):
    labels = host.split('.')
    if (len(labels) > 2 and len(labels[-1]) == 2
            and labels[-2] in {'ac', 'co', 'com', 'edu', 'gov', 'net', 'org'}):
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def dns_details(host, timeout, extended):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return {'address_literal': str(address)}, []
    try:
        r = resolver(timeout)
        r.cache = DNS_CACHE
        addresses, chain, status, errors = dns_lookup(host, r)
    except (dns.exception.DNSException, OSError) as exc:
        return {}, [f'DNS: {exc}']
    result = {'cname_chain': chain, **addresses, 'status': status}
    if extended:
        domain = result['registration_domain_guess'] = base_domain_guess(host)
        for kind in ('NS', 'MX'):
            try:
                result[kind] = sorted(record.to_text() for record in r.resolve(domain + '.', kind))
                status[kind] = 'OK'
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN) as exc:
                result[kind] = []
                status[kind] = 'NXDOMAIN' if isinstance(exc, dns.resolver.NXDOMAIN) else 'NODATA'
            except (dns.exception.DNSException, OSError) as exc:
                status[kind] = 'ERROR'
                errors.append(f'DNS {kind}: {exc}')
    return result, errors


def parse_headers(raw):
    selected, cookies = {}, set()
    for line in raw.splitlines():
        if line.startswith('HTTP/'):
            selected, cookies = {}, set()
        key, sep, value = line.partition(':')
        if not sep or not value.strip():
            continue
        key, value = key.lower(), value.strip()
        if key == 'set-cookie':
            name, equal, _ = value.partition('=')
            if equal and re.fullmatch(r"[\w!#$%&'*+.^`|~-]{1,128}", name):
                cookies.add(name)
        elif key in HEADERS:
            if key == 'cache-status' and key in selected:
                value = selected[key] + ', ' + value
            selected[key] = ('(present)' if key == 'x-akamai-session-info'
                             else value if key == 'location' else value[:1000])
    return selected, sorted(cookies)


def curl_supports_certinfo():
    try:
        result = subprocess.run(['curl', '--disable', '--version'], capture_output=True,
                                text=True, timeout=2, check=True)
    except (OSError, subprocess.SubprocessError):
        return False
    version = re.match(r'curl (\d+)\.(\d+)\.', result.stdout)
    return bool(version and tuple(map(int, version.groups())) >= (7, 88))


def certificate_common_name(subject):
    # DN delimiters can occur inside quoted values or be escaped with a backslash.
    separator = r'[,;+]'
    if re.match(r'\s*[\w.]+=', subject):
        # curl's native formatter also uses a slash before longer uppercase attribute names.
        separator += r'|/(?=[A-Z]{3,}[\w.]*=)'
    attributes = re.finditer(
        r'\s*([\w.]+)\s*=\s*("(?:\\.|[^"\\])*"|(?:\\.|[^\\",+;])*?)'
        rf'\s*(?:{separator}|$)', subject,
    )
    for attribute in attributes:
        key, value = attribute.groups()
        if key.casefold() not in {'cn', 'commonname', '2.5.4.3', 'oid.2.5.4.3'}:
            continue
        if value.startswith('"'):
            value = value[1:-1]
        decoded = bytearray()
        for part in re.finditer(r'\\([0-9a-fA-F]{2})|\\(.)|([^\\]+)', value):
            hex_pair, escaped, literal = part.groups()
            if hex_pair:
                octet = int(hex_pair, 16)
                if octet < 32 or octet == 127:
                    decoded.extend(part[0].encode('ascii'))
                else:
                    decoded.append(octet)
            else:
                decoded.extend((escaped or literal).encode('utf-8'))
        return decoded.decode('utf-8', errors='replace')
    return ''


def certificate_details(certinfo):
    # The first certificate in curl's chain is the peer's leaf certificate.
    fields, pem_marker, rest = certinfo.partition('-----BEGIN CERTIFICATE-----')
    details = {}
    for line in fields.splitlines():
        key, _, value = line.partition(':')
        key = key.lower()
        if value.strip() and key in {'subject', 'issuer', 'expire date'}:
            details.setdefault(key, value if key == 'subject' else value.strip())
    cert = {}
    if common_name := certificate_common_name(details.get('subject', '')):
        cert['cn'] = common_name
    if 'issuer' in details:
        cert['issuer'] = details['issuer']
    if 'expire date' in details:
        value = details['expire date']
        try:
            expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)
        except (ValueError, OverflowError, OSError):
            try:
                iso_value = value.removesuffix(' GMT')
                if iso_value.endswith('Z'):
                    iso_value = iso_value[:-1] + '+00:00'
                expiry = datetime.fromisoformat(iso_value)
                expiry = expiry.astimezone(timezone.utc) if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)
            except ValueError:
                expiry = None
        if expiry is not None:
            cert['expires_utc'] = expiry.isoformat()
            cert['days_remaining'] = round((expiry - datetime.now(timezone.utc)).total_seconds() / 86400, 2)
    pem_body, pem_end, _ = rest.partition('-----END CERTIFICATE-----')
    if pem_marker and pem_end:
        try:
            der = ssl.PEM_cert_to_DER_cert(pem_marker + pem_body + pem_end)
        except ValueError:
            pass
        else:
            if der:
                cert['sha256'] = hashlib.sha256(der).hexdigest()
    return cert


def http_get(url, args):
    marker = '\nSITEPROBE_META\t'
    https = url.startswith('https://')
    tls = 'no TLS connection' if https else 'not requested'
    write_out = marker + ('%{http_code}\t%{remote_ip}\t%{time_total}\t%{time_appconnect}'
                          '\t%{http_version}\t%{time_namelookup}\t%{time_connect}'
                          '\t%{time_starttransfer}\n')
    if https and args.curl_certinfo:
        write_out += '%{certs}'
    command = [
        'curl', '--disable', '--noproxy', '*', '--globoff', '--silent', '--show-error',
        '--proto', '=http,https', '--connect-timeout', str(args.connect),
        '--max-time', str(args.timeout), '--max-filesize', '1048576',
        '--user-agent', 'SiteProbe/1.0', '--dump-header', '-', '--output', os.devnull,
        '--write-out', write_out,
    ]
    if args.insecure:
        command.append('--insecure')
    if args.debug_headers:
        command += ['--header', 'Pragma: akamai-x-get-request-id, akamai-x-cache-on']
    try:
        proc = subprocess.run(command + ['--url', url], capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=args.timeout + 2)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'headers': {}, 'cookie_names': [], 'tls': tls, 'error': f'HTTP: {exc}'}
    raw, _, meta = proc.stdout.rpartition(marker)
    transfer, _, certinfo = meta.partition('\n')
    status, ip, elapsed, appconnect, version, lookup, connect, starttransfer = (
        transfer.split('\t') + [''] * 8
    )[:8]
    http_status = int(status) if status.isascii() and status.isdigit() and status != '000' else None
    if version == '1':
        version = '1.0'
    resolved_at, connected_at, handshake_at, first_byte_at = (
        float(value or '0') for value in (lookup, connect, appconnect, starttransfer)
    )
    if https:
        if not args.insecure and proc.returncode in {51, 60, 83}:
            tls = 'verification failed'
        elif http_status or handshake_at > 0:
            tls = 'skipped (-k)' if args.insecure else 'verified'
    timings_ms = {}
    if resolved_at or connected_at:
        timings_ms['dns'] = round(resolved_at * 1000, 3)
    if connected_at:
        timings_ms['connect'] = round(max(0, connected_at - resolved_at) * 1000, 3)
    if handshake_at and connected_at:
        timings_ms['tls_handshake'] = round(max(0, handshake_at - connected_at) * 1000, 3)
    if first_byte_at or http_status:
        timings_ms['ttfb'] = round(first_byte_at * 1000, 3)
    if elapsed:
        timings_ms['transfer'] = round(float(elapsed) * 1000, 3)
    headers, cookies = parse_headers(raw)
    result = {
        'status': http_status, 'ip': ip, 'duration_s': elapsed, 'curl_code': proc.returncode,
        'tls': tls, 'http_version': version if http_status and version != '0' else '',
        'headers': headers, 'cookie_names': cookies,
    }
    if timings_ms:
        result['timings_ms'] = timings_ms
    if certinfo and (cert := certificate_details(certinfo)):
        result['tls_certificate'] = cert
    if proc.returncode == 63 and result['status']:
        # Headers are usable even when curl stops after reaching the body size cap.
        result['body_size_limited'] = True
    elif proc.returncode:
        result['error'] = proc.stderr.strip() or f'curl exit {proc.returncode}'
    return result


def observe(hop):
    h = hop.get('headers', {})
    names = {name.lower() for name in hop.get('cookie_names', [])}
    server = h.get('server', '').lower()
    host = hop['hostname']
    aliases = [host] + [target for _, target in hop['dns'].get('cname_chain', [])]
    evidence = {'akamai': [], 'edge': {}, 'waf': {}, 'security': {}}
    matches = {'waf': {}, 'security': {}}

    def add(category, vendor, signal):
        evidence[category].setdefault(vendor, []).append(signal)

    def match(category, product, signal, rule_id, source, value):
        add(category, product, signal)
        matches[category].setdefault(product, []).append({
            'id': rule_id, 'source': source, 'matched': value,
        })

    for alias in aliases:
        if suffix(alias, EDGE):
            evidence['akamai'].append(f'DNS delivery suffix: {alias}')
        if suffix(alias, STAGING):
            evidence['akamai'].append(f'DNS staging suffix: {alias}')
        for vendor, domains in EDGE_SUFFIXES.items():
            if suffix(alias, domains):
                add('edge', vendor, f'DNS suffix: {alias}')
        if ELB_HOSTNAME.fullmatch(alias.rstrip('.')):
            add('edge', 'AWS ELB', f'ELB DNS name: {alias}')
    strong, weak, _ = http_signals([hop])
    evidence['akamai'].extend(strong + weak)
    if h.get('cf-ray') or 'cloudflare' in server:
        add('edge', 'Cloudflare', 'cf-ray or Cloudflare Server header')
    if h.get('x-amz-cf-id') or 'cloudfront' in server + h.get('via', '').lower():
        add('edge', 'CloudFront', 'x-amz-cf-id or CloudFront Server/Via header')
    if re.fullmatch(r'awselb(?:/[0-9]+(?:\.[0-9]+)*)?', server):
        add('edge', 'AWS ELB', f"Server: {h['server']}")
    if h.get('x-azure-ref'):
        add('edge', 'Azure edge', 'x-azure-ref')
    if h.get('x-fastly-request-id') or re.match(r'cache-[a-z]{3}\d+-[A-Z]{3}', h.get('x-served-by', '')):
        add('edge', 'Fastly', 'Fastly request or cache identifier')
    incapsula_cookies = sorted(name for name in names if name.startswith(('incap_ses_', 'visid_incap_')))
    if incapsula_cookies:
        match('security', 'Imperva', 'Incapsula cookie name', 'imperva.incapsula_cookie',
              'cookie name', ', '.join(incapsula_cookies))
    if h.get('x-sucuri-id') or h.get('x-sucuri-cache') or 'sucuri' in server:
        add('edge', 'Sucuri', 'Sucuri proxy header')
    if h.get('cf-mitigated', '').lower() == 'challenge':
        match('security', 'Cloudflare', 'cf-mitigated: challenge', 'cloudflare.challenge_header',
              'cf-mitigated', h['cf-mitigated'])
    bot_cookies = names & {'_abck', 'ak_bmsc', 'bm_sz', 'bm_sv', 'bm_mi', 'bm_lso'}
    if bot_cookies:
        cookie_names = ', '.join(sorted(bot_cookies))
        match('security', 'Akamai', 'Bot-cookie names: ' + cookie_names, 'akamai.bot_cookie',
              'cookie name', cookie_names)
    if h.get('x-sucuri-block'):
        match('waf', 'Sucuri Website Firewall', 'x-sucuri-block', 'sucuri.block_header',
              'x-sucuri-block', h['x-sucuri-block'])
    if re.match(r'blocked_by_custom_response_for_awsmanagedrules', h.get('x-blocked-by-waf', ''), re.I):
        match('waf', 'AWS WAF', 'AWS Managed Rules block header', 'aws_waf.managed_rules_block',
              'x-blocked-by-waf', h['x-blocked-by-waf'])
    if h.get('x-amzn-waf-action', '').lower() in {'captcha', 'challenge'}:
        match('waf', 'AWS WAF', 'x-amzn-waf-action', 'aws_waf.action_header',
              'x-amzn-waf-action', h['x-amzn-waf-action'])
    if token := re.search(r'\bmod[_ -]?security\b', h.get('server', ''), re.I):
        match('waf', 'ModSecurity', 'ModSecurity Server header', 'modsecurity.server_token',
              'server', token.group())
    if token := re.search(r'\bwf[_-]?waf\b', h.get('server', ''), re.I):
        match('waf', 'Wordfence', 'Wordfence WAF Server header', 'wordfence.server_token',
              'server', token.group())
    if 'fortiwafsid' in names:
        match('waf', 'FortiWeb', 'FORTIWAFSID cookie name', 'fortiweb.session_cookie',
              'cookie name', 'FORTIWAFSID')

    findings = []
    for product, rules in matches['waf'].items():
        sources = {rule['source'] for rule in rules}
        strength = 'corroborated' if len(sources) > 1 else 'product-specific'
        findings.append({'product': product, 'strength': strength, 'rules': rules})
    for product, rules in matches['security'].items():
        findings.append({'product': product, 'strength': 'security-service', 'rules': rules})

    if matches['waf']:
        status = 'WAF signature observed'
    elif matches['security']:
        status = 'Security service signal'
    elif hop.get('status'):
        status = 'No WAF signal observed'
    else:
        status = 'Not assessed'
    return evidence, strong, {'status': status, 'findings': findings}


@functools.lru_cache(maxsize=4096)
def lookup_json(url, timeout):
    try:
        response = subprocess.run([
            'curl', '--disable', '--silent', '--show-error', '--fail', '--noproxy', '*',
            '--proto', '=https', '--proto-redir', '=https', '--location', '--max-redirs', '4',
            '--max-time', str(timeout), '--max-filesize', '2097152', '--url', url,
        ], capture_output=True, check=True, timeout=timeout + 2)
        data = json.loads(response.stdout)
        if not isinstance(data, dict):
            raise ValueError('Expected a JSON object')
        return data, ''
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        stderr = getattr(exc, 'stderr', None) or b''
        return {}, f'{url}: {stderr.decode(errors="replace").strip() or exc}'


def enrich(hop, args):
    errors, details = hop['errors'], {}
    host = hop['hostname']
    ip = hop.get('ip') or hop['dns'].get('address_literal')
    if args.enrich and '.' in host and not hop['dns'].get('address_literal'):
        domain = hop['dns'].get('registration_domain_guess') or base_domain_guess(host)
        registration, error = lookup_json(f'https://rdap.org/domain/{domain}', args.timeout)
        if error:
            errors.append(error)
        else:
            try:
                registrar = next((field[3] for entity in registration.get('entities', [])
                                  if 'registrar' in entity.get('roles', [])
                                  for field in (entity.get('vcardArray') or [None, []])[1]
                                  if len(field) >= 4 and field[0] == 'fn'), '')
                expiry = next((event.get('eventDate', '') for event in registration.get('events', [])
                               if event.get('eventAction') in ('expiration', 'expiry')), '')
            except (AttributeError, IndexError, TypeError):
                errors.append(f'Domain RDAP returned malformed data for {domain}')
            else:
                details.update(registration_domain_guess=domain, registrar=registrar, expiry=expiry)
    if not ip or not public(ip):
        return details
    if args.enrich:
        owner, error = rdap_lookup(ip, args.timeout)
        if error:
            errors.append(error)
        else:
            details['ip_registration'] = owner
    if args.network:
        ptr, ptr_error = ptr_lookup(ip, args.dns_timeout, None)
        asn, asn_error = asn_lookup(ip, args.dns_timeout, None)
        details.update(ptr=ptr, asn=asn)
        errors.extend(error for error in (ptr_error, asn_error) if error)
    if args.geo:
        location, error = lookup_json(f'https://ipwho.is/{ip}', args.timeout)
        if error or location.get('success') is not True:
            errors.append(error or f'Geolocation unavailable for {ip}')
        else:
            details['geo'] = {key: location.get(key) for key in ('city', 'region', 'country')}
            connection = location.get('connection')
            if isinstance(connection, dict):
                details['geo']['organization'] = connection.get('org')
    return details


def probe(target, args):
    start = time.monotonic()
    report = {
        'input': redact_userinfo(target.value), 'source': target.source, 'line': target.line,
        'checked_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'hops': [], 'errors': [], 'redirects_followed': 0, 'settings': args.settings,
        'akamai': 'Inconclusive', 'edge_providers': [], 'waf_products': [], 'security_services': [],
        'waf_observation': 'Inconclusive',
    }
    try:
        url = normalize(target.value)
    except ValueError as exc:
        report.update(outcome='Invalid input', errors=[str(exc)], duration_s=0)
        return report
    report.update(url=url, hostname=urlsplit(url).hostname)
    seen, providers, wafs, security = set(), set(), set(), set()
    dns_by_host = {}
    akamai_dns, akamai_staging, akamai_http, akamai_weak = False, False, False, False
    for number in range(args.max_hops + 1):
        seen.add(url)
        parts = urlsplit(url)
        host = parts.hostname
        if host not in dns_by_host:
            dns_by_host[host] = dns_details(host, args.dns_timeout, args.dns_records)
        dns_data, dns_errors = dns_by_host[host]
        hop = {
            'hop': number, 'url': url, 'hostname': host, 'scheme': parts.scheme,
            'dns': dns_data, 'errors': list(dns_errors), 'headers': {}, 'cookie_names': [],
            'tls': 'not requested',
        }
        if not args.dns_only:
            hop.update(http_get(url, args))
            if hop.get('error'):
                hop['errors'].append(hop['error'])
        location = hop['headers'].get('location')
        if location:
            hop['headers']['location'] = redact_userinfo(location)
        evidence, strong, waf_assessment = observe(hop)
        hop['evidence'] = evidence
        hop['waf_assessment'] = waf_assessment
        hop['enrichment'] = enrich(hop, args)
        report['hops'].append(hop)

        delivery = any(item.startswith('DNS delivery') for item in evidence['akamai'])
        staging = any(item.startswith('DNS staging') for item in evidence['akamai'])
        akamai_dns |= delivery
        akamai_staging |= staging
        akamai_http |= bool(strong)
        akamai_weak |= bool(evidence['akamai'])
        if delivery or staging or strong:
            providers.add('Akamai')
        providers.update(evidence['edge'])
        wafs.update(evidence['waf'])
        security.update(evidence['security'])

        if args.dns_only:
            outcome = 'DNS only'
            break
        if hop.get('error'):
            outcome = 'HTTP error'
            break
        if not hop.get('status'):
            outcome = 'No HTTP response'
            break
        if hop['status'] not in REDIRECTS:
            outcome = 'HTTP response'
            break
        if not location:
            outcome = 'Redirect missing Location'
            break
        try:
            destination = urljoin(url, location)
            if urlsplit(destination).scheme not in {'http', 'https'}:
                raise ValueError('Unsupported redirect scheme')
            next_url = normalize(destination)
        except ValueError as exc:
            outcome = 'Invalid redirect'
            hop['errors'].append(f'Redirect: {exc}')
            break
        if next_url in seen:
            outcome = 'Redirect loop'
            break
        if number == args.max_hops:
            outcome = 'Redirect limit'
            break
        url = next_url

    if akamai_staging and akamai_dns:
        akamai = 'Delivery and staging DNS evidence'
    elif akamai_staging:
        akamai = 'Staging DNS evidence'
    elif akamai_dns and akamai_http:
        akamai = 'DNS and HTTP evidence'
    elif akamai_dns:
        akamai = 'DNS evidence'
    elif akamai_http:
        akamai = 'HTTP evidence'
    elif akamai_weak:
        akamai = 'Weak HTTP signal'
    elif any(hop.get('status') for hop in report['hops']):
        akamai = 'No signal observed'
    else:
        akamai = 'Inconclusive'

    if wafs:
        waf_observation = 'WAF signature observed'
    elif security:
        waf_observation = 'Security service signal'
    elif any(hop.get('status') for hop in report['hops']):
        waf_observation = 'No WAF signal observed'
    else:
        waf_observation = 'Not assessed'
    initial_dns = report['hops'][0]['dns']
    report.update(
        initial_cname_chain=' | '.join(f'{src} -> {dst}' for src, dst in initial_dns.get('cname_chain', [])),
        initial_ipv4=' '.join(initial_dns.get('A', [])),
        initial_ipv6=' '.join(initial_dns.get('AAAA', [])),
        final_url=hop['url'] if not args.dns_only else '', http_status=hop.get('status'),
        remote_ip=hop.get('ip', ''), final_server=hop['headers'].get('server', ''),
        outcome=outcome, redirects_followed=hop['hop'],
        akamai=akamai, edge_providers=sorted(providers), waf_products=sorted(wafs),
        security_services=sorted(security),
        waf_observation=waf_observation, duration_s=round(time.monotonic() - start, 3),
        errors=[f"Hop {item['hop']}: {error}" for item in report['hops'] for error in item['errors']],
    )
    timings = hop.get('timings_ms', {})
    certificate = hop.get('tls_certificate', {})
    headers = hop['headers']
    age = headers.get('age', '')
    report.update(
        final_http_version=hop.get('http_version'), final_tls=hop['tls'],
        final_cache_status=headers.get('cache-status'),
        final_cache_age_s=age if age.isascii() and age.isdigit() else '',
        final_vendor_cache={name: value for name, value in headers.items()
                            if name in CACHE_HEADERS - {'cache-status', 'age'}} or '',
        final_cert_issuer=certificate.get('issuer'), final_cert_expires_utc=certificate.get('expires_utc'),
        final_cert_days_remaining=certificate.get('days_remaining'), final_cert_sha256=certificate.get('sha256'),
        final_cert_cn=certificate.get('cn'),
        **{f'final_{name}_ms': value for name, value in timings.items()},
    )
    return report


def read_targets(stream, source, fmt, column):
    if fmt == 'text':
        for line, raw in enumerate(stream, 1):
            value = raw.strip()
            if value and not value.startswith('#'):
                yield Target(value, source, line)
        return
    reader = csv.reader(stream, strict=True)
    try:
        header = next(reader, None)
        if not header:
            raise ValueError(f'{source}: missing CSV header')
        normalized = [name.strip().casefold() for name in header]
        candidates = (column.casefold(),) if column else (
            'domain.name', 'url', 'hostname', 'domain', 'host', 'target',
        )
        for name in candidates:
            if name in normalized:
                if normalized.count(name) > 1:
                    raise ValueError(f'{source}: duplicate target column {name!r}')
                index = normalized.index(name)
                break
        else:
            raise ValueError(f'{source}: target column unavailable; use --column NAME')
        for row in reader:
            if not row:
                continue
            if len(row) != len(header):
                raise ValueError(f'{source}:{reader.line_num}: expected {len(header)} CSV fields, got {len(row)}')
            value = row[index].strip()
            if value:
                yield Target(value, source, reader.line_num)
    except csv.Error as exc:
        raise ValueError(f'{source}:{reader.line_num}: {exc}') from exc


def run_targets(targets, args):
    if args.workers == 1:
        yield from (probe(target, args) for target in targets)
        return
    pool = ThreadPoolExecutor(max_workers=args.workers)
    pending = deque()
    try:
        for target in targets:
            pending.append(pool.submit(probe, target, args))
            if len(pending) == args.workers * 2:
                yield pending.popleft().result()
        while pending:
            yield pending.popleft().result()
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def json_cell(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'))


def csv_text(value):
    if isinstance(value, str):
        if value.startswith(('=', '+', '-', '@', '\t', '\r', '\n')):
            return "'" + value
        return value
    if isinstance(value, (list, dict)):
        return json_cell(value)
    return value


def add_to_csv(writer, report):
    writer.writerow({field: csv_text(report.get(field, '')) for field in writer.fieldnames})


def read_baseline(path):
    reports = {}
    digest = hashlib.sha256()
    with path.open(encoding='utf-8-sig', newline='') as stream:
        reader = csv.DictReader(stream, strict=True)
        if not set(LEGACY_CSV_FIELDS).issubset(reader.fieldnames or ()):
            raise ValueError('Baseline CSV does not have the SiteProbe report header')
        for row in reader:
            try:
                if None in row or None in row.values():
                    raise ValueError
                for field in ('hops', 'edge_providers', 'settings'):
                    row[field] = json.loads(row[field])
                hops = row['hops']
                if (not isinstance(row['settings'], dict) or not isinstance(row['edge_providers'], list)
                        or not isinstance(hops, list) or any(
                            not isinstance(hop, dict) or not isinstance(hop.get('url'), str)
                            or not isinstance(hop.get('hostname'), str)
                            or not isinstance(hop.get('dns'), dict)
                            or not isinstance(hop['dns'].get('status', {}), dict)
                            or not isinstance(hop.get('tls_certificate', {}), dict) for hop in hops
                        )):
                    raise ValueError
            except ValueError:
                raise ValueError(f'Invalid baseline CSV record ending at line {reader.line_num}') from None
            # Comparison columns from previous runs are not inputs to a new comparison.
            digest.update(json_cell([row[field] for field in LEGACY_CSV_FIELDS]).encode('ascii'))
            url = row['url']
            if url and (url not in reports or row['checked_utc'] >= reports[url]['checked_utc']):
                reports[url] = {key: row[key] for key in
                                ('checked_utc', 'final_url', 'outcome', 'edge_providers', 'settings')}
                reports[url]['hops'] = [
                    {key: hop[key] for key in ('url', 'hostname', 'dns', 'tls', 'tls_certificate') if key in hop}
                    for hop in hops
                ]
    return reports, digest.hexdigest()


def compare_report(report, baseline):
    changes = []
    report['changes'] = changes
    if not report.get('url'):
        report['comparison_status'] = 'Invalid target'
        return
    if baseline is None:
        report['comparison_status'] = 'No baseline'
        return
    report['baseline_checked_utc'] = baseline['checked_utc']

    def record(field, before, after, **context):
        if before != after:
            changes.append(dict(field=field, before=before, after=after, **context))

    old_complete = baseline['outcome'] == 'HTTP response'
    complete = report['outcome'] == 'HTTP response'
    old_path = [hop['url'] for hop in baseline['hops']]
    path = [hop['url'] for hop in report['hops']]
    if old_complete and complete and baseline['final_url'] != report['final_url']:
        record('final_url', baseline['final_url'], report['final_url'])
    elif (any(before != after for before, after in zip(old_path, path))
          or (old_complete and len(path) > len(old_path))
          or (complete and len(old_path) > len(path))):
        record('redirect_path', old_path, path)

    old_dns_by_host = {hop['hostname']: hop['dns'] for hop in baseline['hops']}
    checked_hosts = set()
    old_hops = {hop['url']: hop for hop in baseline['hops']}
    for hop in report['hops']:
        host = hop['hostname']
        old_dns, dns = old_dns_by_host.get(host, {}), hop['dns']
        if (host not in checked_hosts and old_dns.get('status', {}).get('CNAME') in {'OK', 'NXDOMAIN'}
                and dns.get('status', {}).get('CNAME') in {'OK', 'NXDOMAIN'}):
            record('cname_chain', old_dns.get('cname_chain', []), dns.get('cname_chain', []), hostname=host)
            checked_hosts.add(host)
        old = old_hops.get(hop['url'])
        if old is None:
            continue
        if (hop['scheme'] == 'https' and old.get('tls') not in (None, 'not requested')
                and hop['tls'] != 'not requested'
                and baseline['settings'].get('insecure') == report['settings']['insecure']):
            record('tls', old['tls'], hop['tls'], url=hop['url'])
        old_cert, cert = old.get('tls_certificate', {}), hop.get('tls_certificate', {})
        if old_cert.get('sha256') and cert.get('sha256'):
            record('tls_certificate', old_cert['sha256'], cert['sha256'], url=hop['url'])
        else:
            for key in ('issuer', 'expires_utc'):
                if old_cert.get(key) and cert.get(key):
                    record(f'cert_{key}', old_cert[key], cert[key], url=hop['url'])

    both_dns = baseline['outcome'] == report['outcome'] == 'DNS only'
    if (old_complete and complete) or both_dns:
        record('edge_providers', baseline['edge_providers'], report['edge_providers'])
    report['comparison_status'] = 'Changed' if changes else 'No changes observed'


def resume_prefix(stream, targets, settings):
    reader = csv.DictReader(stream, strict=True)
    fields = tuple(reader.fieldnames or ())
    if fields not in (CSV_FIELDS, PREVIOUS_CSV_FIELDS, LEGACY_CSV_FIELDS):
        raise ValueError('Resume CSV does not have the SiteProbe report header')
    if fields == LEGACY_CSV_FIELDS and 'baseline_sha256' in settings:
        raise ValueError('Comparison needs a CSV with comparison columns; use a new output path')
    count = 0
    for row in reader:
        count += 1
        if None in row or None in row.values() or row['hops'] == '':
            raise ValueError(f'Incomplete resume record {count}')
        try:
            json.loads(row['hops'])
        except ValueError:
            raise ValueError(f'Incomplete resume record {count}') from None
        if row['settings'] != json_cell(settings):
            raise ValueError('Resume requires the original probe settings')
        target = next(targets, None)
        if target is None or (row['input'], row['source'], row['line']) != (
            csv_text(redact_userinfo(target.value)), csv_text(target.source), str(target.line)
        ):
            raise ValueError(f'Resume input differs at target {count}')
    return count, fields


def table(report, verbosity):
    width = max(44, min(shutil.get_terminal_size((100, 24)).columns, 112))
    label_width = 15
    value_width = width - label_width - 7
    border = '+' + '-' * (label_width + 2) + '+' + '-' * (value_width + 2) + '+'

    def field(label, value):
        value = str(value if value is not None and value != '' else '—')
        value = ''.join(char if char.isprintable() else ' ' for char in value)
        for part in textwrap.wrap(value, value_width, break_on_hyphens=False) or ['']:
            print(f'| {label:<{label_width}} | {part:<{value_width}} |')
            label = ''

    print(border)
    field('Target', report['input'])
    for hop in report['hops']:
        print(border)
        status = hop.get('status') or ('DNS' if report['outcome'] == 'DNS only' else '—')
        duration = f"{hop['duration_s']}s" if hop.get('duration_s') else ''
        field(f"Hop {hop['hop']}", '  '.join(filter(None, (str(status), hop.get('ip'), duration))))
        field('URL', hop['url'])
        data = hop['dns']
        if data.get('address_literal'):
            field('IP literal', data['address_literal'])
        if data.get('cname_chain'):
            field('CNAME', ' | '.join(f'{src} → {dst}' for src, dst in data['cname_chain']))
        for record_type in ('A', 'AAAA', 'NS', 'MX'):
            if data.get(record_type):
                field(record_type, ', '.join(data[record_type]))
        if data.get('status'):
            field('DNS status', ' | '.join(f'{key} = {value}' for key, value in data['status'].items()))
        if data.get('registration_domain_guess'):
            field('Domain guess', data['registration_domain_guess'])
        if report['outcome'] != 'DNS only':
            field('TLS', hop['tls'])
        if hop.get('http_version'):
            field('HTTP version', hop['http_version'])
        if timings := hop.get('timings_ms'):
            labels = {'dns': 'DNS', 'connect': 'connect', 'tls_handshake': 'TLS handshake',
                      'ttfb': 'first byte', 'transfer': 'transfer total'}
            field('HTTP timing', ' | '.join(f'{labels[key]} {value:g} ms' for key, value in timings.items()))
        if cert := hop.get('tls_certificate'):
            if cert.get('cn'):
                field('Cert CN', cert['cn'])
            if cert.get('issuer'):
                field('Cert issuer', cert['issuer'])
            if cert.get('expires_utc'):
                field('Cert expiry UTC', f"{cert['expires_utc']} ({cert['days_remaining']:g} days remaining)")
            if cert.get('sha256'):
                field('Cert SHA-256', cert['sha256'])
        elif hop['tls'] in {'verified', 'skipped (-k)'}:
            field('Certificate', 'Details unavailable')
        for name, value in hop['headers'].items():
            if name in {'location', 'server'}:
                field(name.title(), value)
            elif name in CACHE_HEADERS:
                field('Cache header', f'{name} = {value}')
            else:
                field('HTTP header', f'{name} = {value}')
        if hop['cookie_names']:
            field('Cookie names', ', '.join(hop['cookie_names']))
        if hop.get('body_size_limited'):
            field('HTTP body', 'Size limit reached')
        if verbosity and 'curl_code' in hop:
            field('curl exit code', hop['curl_code'])
        for category, signals in hop['evidence'].items():
            if category in {'waf', 'security'}:
                continue
            label = category.title()
            if isinstance(signals, dict):
                for vendor, values in signals.items():
                    for value in values:
                        field(label, f'{vendor} | {value}')
            else:
                for signal in signals:
                    field(label, signal)
        assessment = hop['waf_assessment']
        field('Hop WAF', assessment['status'])
        for finding in assessment['findings']:
            field('Evidence', f"{finding['product']} | {finding['strength']}")
            for rule in finding['rules']:
                field('Matched rule', f"{rule['id']} | {rule['source']} = {rule['matched']}")
        for name, value in hop['enrichment'].items():
            if name == 'registration_domain_guess' and value == data.get(name):
                continue
            if value:
                label = name.replace('_', ' ').title()
                if len(label) > label_width:
                    label, value = 'Enrichment', f'{label} = {value}'
                field(label, json_cell(value) if isinstance(value, (list, dict)) else value)
        for error in hop['errors']:
            field('Error', error)
    print(border)
    field('Outcome', report['outcome'])
    field('Redirects', report['redirects_followed'])
    if not report['hops']:
        field('Error', '; '.join(report['errors']))
    field('Akamai', report['akamai'])
    field('Edge providers', ', '.join(report['edge_providers']))
    field('WAF', ' | '.join([report['waf_observation']] + report['waf_products']))
    if report['security_services']:
        field('Security', ', '.join(report['security_services']))
    if report.get('comparison_status'):
        field('Comparison', report['comparison_status'])
        if report.get('baseline_checked_utc'):
            field('Baseline UTC', report['baseline_checked_utc'])
        change_labels = {'final_url': 'Final URL', 'redirect_path': 'Redirect path',
                         'cname_chain': 'CNAME chain', 'tls': 'TLS outcome',
                         'tls_certificate': 'Certificate SHA-256', 'edge_providers': 'Edge providers',
                         'cert_issuer': 'Certificate issuer', 'cert_expires_utc': 'Certificate expiry UTC'}
        for change in report['changes']:
            label = change_labels[change['field']]
            if location := change.get('url', change.get('hostname')):
                label += f' at {location}'
            before, after = (v if isinstance(v, str) else json_cell(v)
                             for v in (change['before'], change['after']))
            field('Change', f'{label} | {before} → {after}')
    if verbosity:
        field('Source', f"{report['source']} (line {report['line']})")
        field('Checked UTC', report['checked_utc'])
        field('Total time', f"{report['duration_s']}s")
    if verbosity >= 2:
        field('Settings', ' | '.join(f'{key} = {value}' for key, value in report['settings'].items()))
    print(border, flush=True)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""CSV has one row per target in input order. The hops column holds JSON with
per-hop DNS, HTTP, errors, and evidence. A missing WAF signal is inconclusive.
NS, MX and domain RDAP use a registration-domain guess.

Examples
  python siteprobe.py example.com
  python siteprobe.py -f hosts.txt -e -o report.csv
  python siteprobe.py -f domains.csv -o report.csv --resume
  python siteprobe.py -f domains.csv --compare report.csv -o current.csv --table
  python siteprobe.py -f export.csv --column Website -o -""",
    )
    parser.add_argument('targets', nargs='*', metavar='URL', help='URLs or hostnames (HTTPS by default)')
    parser.add_argument('-f', '-i', '--file', '--input-file', action='append', default=[],
                        help='Read targets from text or CSV; use - for stdin; repeatable')
    parser.add_argument('--input-format', choices=('auto', 'text', 'csv'), default='auto',
                        help='Auto uses the .csv filename extension and assumes text for stdin')
    parser.add_argument('--column', help='CSV target column (auto-detects DOMAIN.Name, url, and common names)')
    parser.add_argument('-o', '--csv', '--output', metavar='PATH',
                        help='Write an incremental CSV report; use - for stdout')
    parser.add_argument('--resume', action='store_true', help='Resume an existing CSV with the same input and probe settings')
    parser.add_argument('--compare', type=Path, metavar='BASELINE.csv',
                        help='Compare observations with a previous SiteProbe CSV by normalized target URL')
    parser.add_argument('--table', action='store_true', help='Also print tables when writing a CSV file')
    parser.add_argument('-v', '--verbose', action='count', default=0,
                        help='Add source, timing and curl exit codes; -vv also shows probe settings')
    parser.add_argument('--workers', type=int, help='Concurrent targets (default 1 for URLs, 6 with --file)')
    parser.add_argument('--progress', type=int, default=100,
                        help='Report progress to stderr every N rows during file input (0 disables)')
    parser.add_argument('-t', '--timeout', type=float, default=12.0, help='HTTP timeout per hop in seconds (default 12)')
    parser.add_argument('--connect', type=float, default=4.0, help='HTTP connect timeout in seconds (default 4)')
    parser.add_argument('--dns-timeout', type=float, default=2.0, help='Timeout per DNS lookup in seconds (default 2)')
    parser.add_argument('--max-hops', type=int, default=10, help='Maximum redirects followed (default 10)')
    parser.add_argument('-k', '--insecure', action='store_true', help='Skip target TLS certificate verification')
    parser.add_argument('--dns-only', action='store_true', help='Skip HTTP requests to target URLs')
    parser.add_argument('--dns-records', action=argparse.BooleanOptionalAction, default=True,
                        help='Collect NS and MX for the guessed registration domain (default on)')
    parser.add_argument('-e', '--enrich', action='store_true', help='Query public domain and IP RDAP services')
    parser.add_argument('--network', action='store_true', help='Look up PTR and origin ASN (via Team Cymru) for connected public IPs')
    parser.add_argument('-g', '--geo', action='store_true', help='Query ipwho.is for the connected public IP location')
    parser.add_argument('--debug-headers', action='store_true', help='Request Akamai cache and request-ID response headers')
    args = parser.parse_intermixed_args()
    if not (args.targets or args.file):
        parser.error('Supply a URL, hostname, or --file')
    if args.file.count('-') > 1:
        parser.error('Read stdin only once')
    if args.csv == '-' and args.table:
        parser.error('--table requires a CSV path when combined with --csv')
    if args.resume and (not args.csv or args.csv == '-'):
        parser.error('--resume requires an existing CSV path')
    if args.workers is None:
        args.workers = 6 if args.file else 1
    if not 1 <= args.workers <= 32 or min(args.max_hops, args.progress) < 0:
        parser.error('Use 1–32 workers and nonnegative max-hops and progress values')
    if not all(0 < value < float('inf') for value in (args.timeout, args.connect, args.dns_timeout)):
        parser.error('Timeouts must be positive and finite')
    if dns is None:
        parser.error('dnspython is required; install it with python3 -m pip install dnspython or use the existing .venv')
    if (not args.dns_only or args.enrich or args.geo) and not shutil.which('curl'):
        parser.error('curl is required for HTTP collection and enrichment')
    args.curl_certinfo = not args.dns_only and curl_supports_certinfo()
    args.settings = {name: getattr(args, name) for name in (
        'timeout', 'connect', 'dns_timeout', 'max_hops', 'insecure', 'dns_only',
        'dns_records', 'enrich', 'network', 'geo', 'debug_headers',
    )}
    global DNS_CACHE
    DNS_CACHE = dns.resolver.LRUCache(max_size=16384)

    def targets():
        for index, value in enumerate(args.targets, 1):
            yield Target(value.strip(), 'argument', index)
        for filename in args.file:
            fmt = args.input_format
            if fmt == 'auto':
                fmt = 'csv' if Path(filename).suffix.lower() == '.csv' else 'text'
            if filename == '-':
                yield from read_targets(sys.stdin, 'stdin', fmt, args.column)
            else:
                path = Path(filename).resolve()
                with path.open(encoding='utf-8-sig', newline='') as stream:
                    yield from read_targets(stream, str(path), fmt, args.column)

    items = targets()
    processed = resumed = 0
    try:
        baseline = {}
        if args.compare or args.resume:
            csv.field_size_limit(sys.maxsize)
        if args.compare:
            if args.resume and Path(args.csv).samefile(args.compare):
                raise ValueError('The baseline and output CSV must be separate files')
            baseline, args.settings['baseline_sha256'] = read_baseline(args.compare)
        with ExitStack() as stack:
            stack.callback(items.close)
            fields = CSV_FIELDS
            if args.csv and args.csv != '-':
                output_path = Path(args.csv)
                if args.resume:
                    output = stack.enter_context(output_path.open('r+', encoding='utf-8', newline=''))
                    fcntl.flock(output, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if any(filename != '-' and output_path.samefile(filename) for filename in args.file):
                        raise ValueError('Output CSV must be separate from the input')
                    resumed, fields = resume_prefix(output, items, args.settings)
                    output.seek(0, 2)
                    # A complete CSV record can be readable even without its final newline.
                    with output_path.open('rb') as raw:
                        raw.seek(-1, 2)
                        if raw.read() != b'\n':
                            output.write('\n')
                else:
                    output = stack.enter_context(output_path.open('x', encoding='utf-8', newline=''))
                    fcntl.flock(output, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                output = sys.stdout if args.csv else None
            writer = csv.DictWriter(output, fields) if output is not None else None
            if writer and not args.resume:
                writer.writeheader()
                output.flush()
            reports = run_targets(items, args)
            stack.callback(reports.close)
            for report in reports:
                if args.compare:
                    compare_report(report, baseline.get(report.get('url')))
                if writer:
                    add_to_csv(writer, report)
                    output.flush()
                if not writer or args.table:
                    table(report, args.verbose)
                processed += 1
                if args.file and args.progress and processed % args.progress == 0:
                    print(f'{processed + resumed:,} targets written or displayed', file=sys.stderr, flush=True)
            if not (processed or resumed):
                raise ValueError('No targets found')
    except KeyboardInterrupt:
        print(f'Interrupted after {processed + resumed:,} completed targets', file=sys.stderr)
        return 130
    except (OSError, ValueError, csv.Error) as exc:
        print(f'SiteProbe: {exc}', file=sys.stderr)
        return 2
    if args.file or args.csv:
        print(f'{processed:,} targets processed' + (f', {resumed:,} already in CSV' if resumed else ''),
              file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
