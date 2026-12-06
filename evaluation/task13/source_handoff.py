"""Small local source handoff utility. No install, model copy, network or effects."""
import argparse
import ast
import hashlib
import importlib
import json
import os
from pathlib import Path,PurePosixPath
import sqlite3
import stat
import subprocess
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[2]
BLOCKED={'response/control/case_io.py','response/control/control_worker.py','response/control/live_broker.py',
    'response/control/live_effects.py','response/control/native_client.py'}
NATIVE={'Preflight.cs','NativeNtfs.cs','LabMain.cs'}
MODEL_SHA='5db192ec1bda850d0e1873af705b57d05aad414aa35e8520c8315ece1c509609'


def sha(data):return hashlib.sha256(data).hexdigest()


def allowed_member(name):
    p=PurePosixPath(name)
    if name in BLOCKED:return False
    if p.suffix=='.cs':return name in {'response/control/native/'+x for x in NATIVE}
    if name.startswith('webui/'):return p.suffix in {'.html','.js','.css','.svg','.md'}
    if p.suffix=='.json':return name.startswith('d0/schemas/') or name in {'investigation_v4/ordinal_table.json','research/independent_static_ml/artifacts/model_manifest.json'}
    if p.suffix=='.py':
        return name in {'bc_contracts.py','case_manager.py','case_state.py','context_collector.py','evaluation/__init__.py','research/__init__.py','evaluation/task13/source_handoff.py','evaluation/task13/__init__.py'} or any(name.startswith(folder+'/') for folder in ('agent','d0','dacn','investigation_v3','investigation_v4','monitoring','orchestrator','response','research/independent_static_ml','evaluation/task05c','evaluation/task06a','evaluation/task06b_j','evaluation/task07a'))
    return name in {'requirements.txt','requirements-d0.txt','start.cmd','setup.cmd','response/prevention/capabilities.ps1','evaluation/task13/Prepare-LabVm.ps1','evaluation/task13/Verify-LabVm.ps1','evaluation/task13/LAB_NATIVE_RUNBOOK.md'}


def safe_relative(value):
    p=PurePosixPath(value)
    if not value or p.is_absolute() or '\\' in value or ':' in value or any(x in ('..','.') for x in value.split('/')) or p.as_posix()!=value:raise ValueError('INVALID_RELATIVE_PATH')
    reserved={'CON','PRN','AUX','NUL',*('COM'+str(i) for i in range(1,10)),*('LPT'+str(i) for i in range(1,10))}
    if any(part.endswith(('.',' ')) or part.split('.')[0].upper() in reserved or any(ord(c)<32 or c in '<>"|?*' for c in part) for part in p.parts):raise ValueError('WINDOWS_PATH_ALIAS_DENIED')
    return p


def no_reparse(path):
    for item in (path,*path.parents):
        if item.is_symlink() or (item.exists() and getattr(item.lstat(),'st_file_attributes',0)&0x400):raise ValueError('REPARSE_PATH_DENIED')


def source_files():
    files=set()
    def add(p):
        p=Path(p)
        if p.is_file():
            relative=p.relative_to(ROOT).as_posix()
            if relative in BLOCKED:raise ValueError('ACTIVE_IMPORT_REACHES_PARKED_CODE: '+relative)
            no_reparse(p)
            files.add(p)
            for parent in p.parents:
                if parent==ROOT:break
                init=parent/'__init__.py'
                if init.is_file():files.add(init)
    for directory in ('agent','d0','dacn','investigation_v3','investigation_v4','monitoring','orchestrator','response/prevention'):
        for p in (ROOT/directory).rglob('*.py'):add(p)
    for relative in ('bc_contracts.py','case_manager.py','case_state.py','context_collector.py','response/__init__.py',
        'response/control/__init__.py','response/control/lab.py','response/control/lab_contract.py','response/control/lab_client.py',
        'response/control/lab_cli.py','response/control/contract.py','response/control/store.py',
        'research/independent_static_ml/d5_adapter.py','research/independent_static_ml/pe_extractor.py','research/independent_static_ml/ember_v2.py'):
        add(ROOT/relative)
    def module(name):
        if not name:return
        base=ROOT.joinpath(*name.split('.'))
        add(base.with_suffix('.py'));add(base/'__init__.py')
    done=set()
    while True:
        todo=[p for p in files if p.suffix=='.py' and p not in done]
        if not todo:break
        for p in todo:
            done.add(p);package=list(p.relative_to(ROOT).parts[:-1])
            for node in ast.walk(ast.parse(p.read_text(encoding='utf-8-sig'))):
                if isinstance(node,ast.Import):
                    for alias in node.names:module(alias.name)
                elif isinstance(node,ast.ImportFrom):
                    base=('.'.join(package[:len(package)-node.level+1])+('.'+node.module if node.module else '')) if node.level else node.module
                    module(base)
                    for alias in node.names:module((base+'.' if base else '')+alias.name)
    for folder,extensions in (('d0/schemas',{'.json'}),('webui',{'.html','.js','.css','.svg','.md'})):
        for p in (ROOT/folder).rglob('*'):
            if p.is_file() and p.suffix in extensions:add(p)
    for name in NATIVE:add(ROOT/'response/control/native'/name)
    for relative in ('requirements.txt','requirements-d0.txt','start.cmd','setup.cmd','investigation_v4/ordinal_table.json',
        'research/independent_static_ml/artifacts/model_manifest.json','response/prevention/capabilities.ps1',
        'evaluation/task13/Prepare-LabVm.ps1','evaluation/task13/Verify-LabVm.ps1','evaluation/task13/LAB_NATIVE_RUNBOOK.md',
        'evaluation/task13/source_handoff.py'):
        add(ROOT/relative)
    return sorted(files)


def build(output):
    output=Path(os.path.abspath(output));no_reparse(output);output.mkdir(exist_ok=False)
    entries=[];archive=output/'source.zip'
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for p in source_files():
            relative=p.relative_to(ROOT).as_posix();safe_relative(relative)
            if not allowed_member(relative):raise ValueError('NONACTIVE_SOURCE_MEMBER: '+relative)
            data=p.read_bytes()
            entries.append({'path':relative,'size':len(data),'sha256':sha(data)});z.writestr(relative,data)
    manifest={'contract':'task13-local-source-handoff-v1','base_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        'scope':'ACTIVE_LOCAL_UNCOMMITTED_SOURCE','dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT)),
        'files':entries,'archive_sha256':sha(archive.read_bytes()),'model_required_sha256':MODEL_SHA,
        'excluded':['runtime data/PE/weights/keys/env/Git','parked service/CaseIO/token/installer','evaluation datasets/results','coding-agent config/skills']}
    (output/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
    return {'files':len(entries),'archive':str(archive),'archive_sha256':manifest['archive_sha256'],'manifest_sha256':sha((output/'manifest.json').read_bytes())}


def verify(archive,manifest,expected_zip,expected_manifest,destination=None):
    archive,manifest=Path(archive),Path(manifest)
    if archive.stat().st_size>16*1024*1024 or manifest.stat().st_size>512*1024:raise ValueError('HANDOFF_INPUT_BUDGET')
    if sha(archive.read_bytes())!=expected_zip or sha(manifest.read_bytes())!=expected_manifest:raise ValueError('HANDOFF_INDEPENDENT_PIN_MISMATCH')
    body=json.loads(manifest.read_text(encoding='utf-8'))
    if body.get('contract')!='task13-local-source-handoff-v1' or body.get('archive_sha256')!=expected_zip:raise ValueError('HANDOFF_CONTRACT')
    entries=body['files'];listed={}
    if not 1<=len(entries)<=512:raise ValueError('HANDOFF_COUNT_BUDGET')
    for item in entries:
        safe_relative(item['path'])
        if not allowed_member(item['path']):raise ValueError('NONACTIVE_SOURCE_MEMBER')
        if item['path'] in listed or type(item['size']) is not int or not 0<=item['size']<=8*1024*1024:raise ValueError('HANDOFF_MEMBER_BUDGET')
        listed[item['path']]=item
    if len({name.casefold() for name in listed})!=len(listed):raise ValueError('HANDOFF_CASE_ALIAS')
    if sum(x['size'] for x in entries)>64*1024*1024:raise ValueError('HANDOFF_TOTAL_BUDGET')
    destination=Path(os.path.abspath(destination)) if destination else None
    if destination:
        no_reparse(destination)
        if destination.exists():raise ValueError('FRESH_DESTINATION_REQUIRED')
    with zipfile.ZipFile(archive) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or set(names)!=set(listed):raise ValueError('HANDOFF_EXTRA_OR_MISSING_MEMBERS')
        # Validate ALL bytes before creating destination or importing any source.
        for info in z.infolist():
            safe_relative(info.filename)
            if info.is_dir() or stat.S_ISLNK(info.external_attr>>16) or info.file_size!=listed[info.filename]['size']:raise ValueError('HANDOFF_MEMBER_KIND')
            with z.open(info) as handle:data=handle.read(listed[info.filename]['size']+1)
            if len(data)!=info.file_size or sha(data)!=listed[info.filename]['sha256']:raise ValueError('HANDOFF_MEMBER_HASH')
        if destination:
            destination.mkdir(exist_ok=False)
            for name in names:
                target=destination.joinpath(*safe_relative(name).parts)
                target.parent.mkdir(parents=True,exist_ok=True);no_reparse(target.parent)
                with z.open(name) as source,target.open('xb') as sink:sink.write(source.read(listed[name]['size']+1))
    return {'status':'VERIFIED','files':len(entries),'destination':str(destination) if destination else None}


def smoke(root,build_output):
    root=Path(os.path.abspath(root));no_reparse(root);sys.path.insert(0,str(root))
    import socket
    def blocked(*_,**__):raise RuntimeError('IMPORT_SMOKE_NETWORK_DENIED')
    socket.socket.connect=blocked;socket.create_connection=blocked
    modules=('dacn.cli','dacn.web.server','investigation_v4.application_v5','evaluation.task05c.agent_replay',
        'evaluation.task06a.consistency','evaluation.task06a.schema_v2','evaluation.task06a.verification','evaluation.task07a.metrics',
        'evaluation.task06b_j.pipeline_metrics','evaluation.task07a.variants','response.control.lab_cli')
    for name in modules:
        loaded=importlib.import_module(name)
        if not Path(loaded.__file__).resolve().is_relative_to(root):raise ValueError('IMPORT_ESCAPED_SOURCE')
    from d0.validate import SCHEMAS,validate,ContractError
    if not {'target_ref','approval_request','tool_result'}<=set(SCHEMAS):raise ValueError('SCHEMAS_MISSING')
    try:validate('target_ref',{})
    except ContractError:pass
    else:raise ValueError('VALIDATOR_DID_NOT_REJECT')
    from dacn.web.server import static_files
    assets=static_files(root/'webui')
    if not {'/','/js/pages/scan.js','/js/pages/detail.js','/styles/tokens.css'}<=set(assets):raise ValueError('UI_ASSETS_MISSING')
    from response.control.lab_client import build_lab_helper
    helper=build_lab_helper(build_output)
    return {'status':'IMPORT_RESOURCE_COMPILE_PASS','modules':len(modules),'schemas':len(SCHEMAS),'assets':len(assets),
        'helper_sha256':helper.sha256,'not_run':['PE execution','native dialog/effects','live model','OS isolation']}


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    b=sub.add_parser('build');b.add_argument('--output',required=True)
    v=sub.add_parser('verify');v.add_argument('--archive',required=True);v.add_argument('--manifest',required=True);v.add_argument('--expected-zip-sha256',required=True);v.add_argument('--expected-manifest-sha256',required=True);v.add_argument('--destination')
    s=sub.add_parser('smoke');s.add_argument('--root',required=True);s.add_argument('--build-output',required=True)
    args=parser.parse_args()
    result=build(args.output) if args.command=='build' else smoke(args.root,args.build_output) if args.command=='smoke' else verify(args.archive,args.manifest,args.expected_zip_sha256,args.expected_manifest_sha256,args.destination)
    print(json.dumps(result,ensure_ascii=True));return 0


if __name__=='__main__':raise SystemExit(main())
