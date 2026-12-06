"""One-time VM lab registration/build. Effects and confirmation stay in the UI.

No auto-approval, elevation, service installation or target execution command.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from dacn.config import AppConfig
from .contract import canonical
from .lab_client import build_lab_helper


def register(config,root,manifest,expected_manifest_sha256):
    if not re.fullmatch(r'[a-f0-9]{64}',expected_manifest_sha256):raise ValueError('EXPECTED_BENIGN_MANIFEST_SHA_REQUIRED')
    with Path(manifest).open('rb') as handle:raw=handle.read(262145)
    if len(raw)>262144 or hashlib.sha256(raw).hexdigest()!=expected_manifest_sha256:raise ValueError('BENIGN_MANIFEST_PIN_MISMATCH')
    destination=config.home/'lab-control'/'registration.json'
    if destination.exists():raise ValueError('REGISTRATION_ALREADY_EXISTS_NO_AUTOMATIC_REPLACEMENT')
    client=build_lab_helper(config.home/'lab-control'/'helper')
    result=client.register(str(Path(root).resolve(strict=True)),json.loads(raw),expected_manifest_sha256)
    destination.parent.mkdir(parents=True,exist_ok=True)
    with destination.open('x',encoding='utf-8') as handle:
        handle.write(canonical(result));handle.flush();os.fsync(handle.fileno())
    return {'mode':'LAB_REAL','registered_root':result['root'],'operator_sid':result['operator_sid'],
        'benign_files':len(result['benign_files']),'validation':'VM_EFFECT_NOT_RUN','registration':str(destination)}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--home',required=True)
    sub=parser.add_subparsers(dest='command',required=True)
    reg=sub.add_parser('register');reg.add_argument('--root',required=True);reg.add_argument('--manifest',required=True);reg.add_argument('--expected-manifest-sha256',required=True)
    args=parser.parse_args()
    try:
        result=register(AppConfig.from_home(args.home),args.root,args.manifest,args.expected_manifest_sha256)
        print(json.dumps(result,ensure_ascii=True,indent=2));return 0
    except (OSError,ValueError,RuntimeError) as error:
        print(json.dumps({'mode':'UNAVAILABLE','error':str(error)},ensure_ascii=True));return 4


if __name__=='__main__':raise SystemExit(main())
