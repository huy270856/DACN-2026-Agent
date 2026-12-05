"""Builds capa_mapping.json from the FULL pinned capa-rules tree (run with the capa venv, needs PyYAML).

The mapping is written from LABELS.md and what each rule's own body tests, namespace by namespace, then by rule name.
Every rule of the tree gets an entry, also the ones that map to nothing, so a reviewer can see all decisions.
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

LABELS = ('FILE_READ', 'FILE_WRITE', 'REGISTRY', 'NETWORK', 'PROCESS_CREATE',
          'DATA_DECODE', 'CHECKSUM', 'CONFIG_PARSE', 'PATTERN_MATCH')
BY_NAME = {
    # files
    'read file on Windows': ['FILE_READ'], 'read file via mapping': ['FILE_READ'], 'read pipe': ['FILE_READ'], 'read from mailslot': ['FILE_READ'],
    'read .ini file': ['FILE_READ', 'CONFIG_PARSE'], 'read virtual disk': ['FILE_READ'], 'read raw disk data': ['FILE_READ'],
    'write file on Windows': ['FILE_WRITE'], 'write pipe': ['FILE_WRITE'], 'overwrite Master Boot Record (MBR)': ['FILE_WRITE'],
    'download and write a file': ['NETWORK', 'FILE_WRITE'], 'receive and write data from server to client': ['NETWORK', 'FILE_WRITE'],
    'read and send data from client to server': ['FILE_READ', 'NETWORK'], 'write and execute a file': ['FILE_WRITE', 'PROCESS_CREATE'],
    'send file using FTP': ['NETWORK'], 'send file via HTTP': ['NETWORK'],
    # registry helpers outside the registry namespace
    'create or open registry key': ['REGISTRY'],
    # network: only rules whose body needs a connection, transfer, name lookup or request
    **{n: ['NETWORK'] for n in (
        'receive data', 'send data', 'resolve DNS', 'connect to HTTP server', 'connect to URL', 'create HTTP request', 'download URL', 'extract HTTP body',
        'get HTTP document via IWebBrowser2', 'prepare HTTP request', 'read data from Internet', 'receive HTTP response', 'send HTTP request',
        'receive HTTP request', 'send HTTP response', 'start HTTP server', 'send ICMP echo request', 'connect socket', 'create raw socket',
        'create VMCI socket', 'receive data on socket', 'send data on socket', 'create TCP socket', 'connect TCP socket', 'create TCP socket via raw AFD driver',
        'connect UDP socket', 'create UDP socket', 'act as TCP client', 'start TCP server', 'send data to Internet', 'query remote server for available data',
        'make an HTTP request with a Cookie', 'send HTTP request with Host header', 'communicate using FTP', 'check Internet connectivity via WinINet',
        'decompress HTTP response via IEncodingFilterFactory', 'capture public ip', 'upload or download file via Dropbox', 'send TCP data via WFP API',
        'create reverse shell')},
    # process creation
    **{n: ['PROCESS_CREATE'] for n in ('execute command', 'create process on Windows', 'create process suspended', 'create a process with modified I/O handles and window',
                                       'execute shell command and capture output', 'execute shell command via Windows Remote Management')},
    # decoding
    **{n: ['DATA_DECODE'] for n in (
        'decode data using Base64 via WinAPI', 'decode data using Base64 via dword translation table', 'decode data using Base64 via VBMI lookup table',
        'decode data using URL encoding', 'decompress data using LZO', 'decompress data using QuickLZ', 'decompress data using UCL', 'decompress data using aPLib',
        'decompress data via IEncodingFilterFactory', 'extract Cabinet on Windows', 'decode PE stored as UUID', 'decrypt payload stored as IPv6 strings',
        'covertly decode and write data to Windows directory using indirect calls',
        # the rule body does not test the direction (same steps or same tables when decoding)
        'encode data using XOR', 'encode data using ADD XOR SUB operations', 'encode data using Base64', 'compress data via ZLIB inflate or deflate')},
    # parsing / matching
    'accept command line arguments': ['CONFIG_PARSE'], 'parse URL': ['CONFIG_PARSE'],
    'search for credit card data': ['PATTERN_MATCH'],
    # checksum
    'validate payment card number using luhn algorithm with lookup table': ['CHECKSUM'],
    'validate payment card number using luhn algorithm with no lookup table': ['CHECKSUM'],
}
# (namespace prefix, labels, names left out)
BY_NAMESPACE = [
    ('data-manipulation/checksum', ['CHECKSUM'], r'$^'),
    ('data-manipulation/hashing', ['CHECKSUM'], r'initialize hashing'),
    ('data-manipulation/hmac', ['CHECKSUM'], r'$^'),
    # Cipher rules test tables, constants or an API family shared by both directions. Left out: pure key set-up,
    # credential handles, public-key signing/encryption, random numbers, and rules that name the encrypting API only.
    ('data-manipulation/encryption', ['DATA_DECODE'],
     r'KSA|create new key|credentials handle|client handle|remote cert|import public key|bigint|reference public RSA|encrypt data using RSA|OpenSSL (?:DSA|ECDSA|RSA)|'
     r'^encrypt data via SSPI|^encrypt data using TEA$|Curve25519|\.NET|EncryptDecryptUtils'),
    ('host-interaction/registry', ['REGISTRY'], r'linked against'),
    ('persistence/registry', ['REGISTRY'], r'$^'),
]
PATTERNS = [(re.compile(r'via .*registry|registry (?:key|value)', re.I), ['REGISTRY'])]


def labels_for(name, namespace):
    if name in BY_NAME:
        return BY_NAME[name], 'name'
    for prefix, labels, out in BY_NAMESPACE:
        if (namespace or '').startswith(prefix):
            return ([], 'left out: ' + prefix) if re.search(out, name) else (labels, 'namespace ' + prefix)
    for pattern, labels in PATTERNS:
        if pattern.search(name):
            return labels, 'pattern'
    return [], ''


def main(rules_dir, out):
    rules, count, per_label = {}, Counter(), {l: [] for l in LABELS}
    for path in sorted(Path(rules_dir).rglob('*.yml')):
        if '.github' in path.parts:
            continue
        meta = yaml.safe_load(path.read_text(encoding='utf-8'))['rule']['meta']
        name, namespace, scope = meta['name'], meta.get('namespace'), meta['scopes'].get('static')
        labels, why = labels_for(name, namespace)
        rules[name] = {'namespace': namespace, 'static_scope': scope, 'labels': labels, 'decided_by': why}
        for l in labels:
            if scope in ('function', 'basic block', 'instruction'):
                per_label[l].append(name)
        count['rules'] += 1
        count['mapped'] += bool(labels)
    missing = sorted(set(BY_NAME) - set(rules))
    if missing:
        raise SystemExit('names in the mapping that are not in the tree: %s' % missing)
    value = {'rules_total': count['rules'], 'rules_mapped': count['mapped'],
             'usable_rules_per_label': {l: len(v) for l, v in per_label.items()},
             'file_scope_policy': 'matches of file-scoped rules belong to no function and give no label',
             'rules': rules}
    Path(out).write_text(json.dumps(value, ensure_ascii=False, indent=1, sort_keys=False), encoding='utf-8', newline='\n')
    print(count, value['usable_rules_per_label'])


if __name__ == '__main__':
    main(*sys.argv[1:])
