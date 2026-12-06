"""Fresh extract and independent pins; synthetic text archives, no code execution."""
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile
import pytest

spec=importlib.util.spec_from_file_location('source_handoff',Path(__file__).resolve().parents[1]/'evaluation/task13/source_handoff.py')
H=importlib.util.module_from_spec(spec);spec.loader.exec_module(H)


def fixture(tmp_path,*,name='dacn/unit_fixture.py',extra=False,wrong_hash=False,missing=False):
    data=b'# inert source text\n';archive=tmp_path/'source.zip';manifest=tmp_path/'manifest.json'
    with zipfile.ZipFile(archive,'w') as z:
        if not missing:z.writestr(name,data)
        if extra:z.writestr('.env',b'INERT_UNLISTED_DATA')
    body={'contract':'task13-local-source-handoff-v1','archive_sha256':H.sha(archive.read_bytes()),
        'files':[{'path':name,'size':len(data),'sha256':'0'*64 if wrong_hash else H.sha(data)}]}
    manifest.write_text(json.dumps(body),encoding='utf-8')
    return archive,manifest,H.sha(archive.read_bytes()),H.sha(manifest.read_bytes())


def test_verified_extract_is_new_and_preserves_existing_destination(tmp_path):
    args=fixture(tmp_path);destination=tmp_path/'new'
    assert H.verify(*args,destination)['files']==1
    assert (destination/'dacn/unit_fixture.py').read_bytes()==b'# inert source text\n'
    with pytest.raises(ValueError,match='FRESH_DESTINATION'):H.verify(*args,destination)
    assert (destination/'dacn/unit_fixture.py').read_bytes()==b'# inert source text\n'


@pytest.mark.parametrize('name',['../outside.py','/absolute.py','C:/outside.py','dacn\\bad.py','dacn/NUL.py','dacn/alias.py.'])
def test_invalid_or_windows_alias_paths_refused_before_writes(tmp_path,name):
    args=fixture(tmp_path,name=name);destination=tmp_path/'new'
    with pytest.raises(ValueError):H.verify(*args,destination)
    assert not destination.exists()


@pytest.mark.parametrize('kind',['extra','missing','wrong_hash','wrong_pin','parked','sensitive'])
def test_extra_missing_hash_pin_parked_sensitive_members_are_denied(tmp_path,kind):
    kwargs={kind:True} if kind in ('extra','missing','wrong_hash') else {}
    if kind=='parked':kwargs['name']='response/control/native/ServiceHost.cs'
    if kind=='sensitive':kwargs['name']='dacn/.env'
    args=list(fixture(tmp_path,**kwargs))
    if kind=='wrong_pin':args[2]='0'*64
    destination=tmp_path/'new'
    with pytest.raises(ValueError):H.verify(*args,destination)
    assert not destination.exists()


def test_active_source_inventory_includes_eval_closure_and_only_three_native_sources():
    paths={p.relative_to(H.ROOT).as_posix() for p in H.source_files()}
    assert {'evaluation/task05c/agent_replay.py','evaluation/task06a/verification.py','evaluation/task06a/grounding.py',
        'evaluation/task07a/metrics.py','evaluation/task06b_j/pipeline_metrics.py','evaluation/task07a/variants.py'}<=paths
    assert {p for p in paths if p.endswith('.cs')}=={'response/control/native/'+n for n in H.NATIVE}
    assert not paths&H.BLOCKED
    assert all(H.allowed_member(p) for p in paths)
