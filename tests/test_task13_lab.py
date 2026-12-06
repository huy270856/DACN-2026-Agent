"""HOST_FAKE_OS lab flow; signed D8/D9 audit is real, all ACL effects in memory."""
import copy
import hashlib
import json
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pytest
import case_state as cs
import case_manager as cm
import context_collector as nb
from dacn.config import AppConfig
from orchestrator.trust import InMemoryKeyProvider,ResponseAuditSigner
from response.control.lab import LabControl
from response.control.contract import fingerprint,validate_receipt
from tests.test_task12_web import cfg,running,make_scan

SID='S-1-5-21-1001'
BEFORE='O:'+SID+'G:'+SID+'D:P(A;;FA;;;'+SID+')'
BLOCKED='O:'+SID+'G:'+SID+'D:P(D;;FX;;;'+SID+')(A;;FA;;;'+SID+')'


class FakeOS:
    def __init__(self,path):self.path=path;self.sddl=BEFORE;self.effects=0;self.ready_change=None;self.lose_result=False
    def inspect(self,registration,path,action,restore=None):
        st=self.path.stat()
        return {'schema_version':'native-control-preflight-v1','target_path':str(self.path),'target_sid':SID,
            'identity':{'volume_id':st.st_dev & 0xffffffff,'volume_serial_64':st.st_dev,'file_id':st.st_ino},'sha256':hashlib.sha256(self.path.read_bytes()).hexdigest(),
            'security_descriptor_sddl':self.sddl,'planned_after_sddl':BLOCKED if action=='BLOCK_FILE_EXECUTION' else BEFORE if action=='ROLLBACK_BLOCK_EXECUTION' else self.sddl}
    def confirm(self,registration,op,digest):
        ready={'schema_version':'control-lab-ready-v1','status':'CONFIRMED_READY','operation_digest':digest,'operator_sid':SID,'method':'NATIVE_SAME_USER_CONFIRMATION'}
        if self.ready_change:self.ready_change(op,ready)
        parent=self
        class Session:
            def write(self,body):
                assert body['schema_version']=='control-lab-apply-v1' and body['operation_digest']==digest
                with broker_store(parent).transaction() as db:
                    assert db.execute('SELECT state FROM lab_intents WHERE action_id=?',(op['action_id'],)).fetchone()[0]=='INTENT_DURABLE'
                    # This independent connection can write: parent closed its SQL tx before effect.
                    db.execute('UPDATE operations SET state=state WHERE action_id=?',(op['action_id'],))
                parent.effects+=1;parent.sddl=op['native_plan']['after_sddl']
            def read(self,timeout):
                if parent.lose_result:raise EOFError('HOST_FAKE_OS result lost after effect')
                plan=op['native_plan']
                return {'schema_version':'control-lab-result-v1','status':'VERIFIED','operation_digest':digest,'operator_sid':SID,
                    'before_sddl':plan['before_sddl'],'after_sddl':plan['after_sddl'],
                    'before_acl_digest':hashlib.sha256(plan['before_sddl'].encode()).hexdigest(),
                    'after_acl_digest':hashlib.sha256(plan['after_sddl'].encode()).hexdigest(),
                    'target_execute_allowed':op['action']=='ROLLBACK_BLOCK_EXECUTION','verification_method':'WIN32_ACCESSCHECK_CURRENT_USER_TOKEN'}
            def close(self):pass
        return Session(),ready


def broker_store(fake):return fake.store


@pytest.fixture
def system(tmp_path):
    config=AppConfig.from_home(tmp_path/'home');root=tmp_path/'owned-lab';root.mkdir();target=root/'inert.exe';target.write_bytes(b'MZ'+b'\0'*200)
    state=cs.build_case_state(nb.collect_file_context(str(target),False,None));cs.save_case_state(state,config.cases_dir)
    fake=FakeOS(target);registration={'root':{'root_id':'ROOT-'+'a'*32,'path':str(root)}}
    keys=InMemoryKeyProvider();broker=LabControl(config,registration,fake,keys);fake.store=broker.store
    return broker,fake,state['case_id'],keys


def request(system,action='BLOCK_FILE_EXECUTION',restore=None,key='lab-request-fixture-0001'):
    broker,_,cid,_=system
    return broker.request(cid,action,idempotency_key=key,restores_receipt_id=restore)


def test_lab_block_separate_restore_signed_d9_and_duplicate_ack(system):
    broker,fake,cid,_=system;pending=request(system)
    assert pending['state']=='LAB_PENDING' and fake.effects==0
    started=cm.read_json(cm.case_path(broker.config.cases_dir,cid))
    assert started['lifecycle_status']=='INVESTIGATING' and len(started['action_history'])==1
    assert started['action_history'][0]['actor']=='MANUAL_LAB_REQUEST'
    with broker.store.transaction() as db:
        operation=broker._row(db.execute('SELECT * FROM operations WHERE action_id=?',(pending['action_id'],)).fetchone())
    assert operation['expected_revision']==started['revision']
    assert request(system)['action_id']==pending['action_id']
    blocked=broker.perform(pending['action_id']);assert blocked['mode']=='LAB_REAL' and fake.effects==1
    first=broker.deliver(blocked['receipt_id']);again=broker.deliver(blocked['receipt_id'])
    assert again['duplicate'] and first['revision']==again['revision']
    state=cm.read_json(cm.case_path(broker.config.cases_dir,cid))
    assert len(state['response_history'])==1 and state['response_history'][0]['receipt']['schema_version']=='response-audit-lab-v1'
    restore=request(system,'ROLLBACK_BLOCK_EXECUTION',blocked['receipt_id'],'lab-restore-fixture-0001')
    assert restore['action_id']!=pending['action_id'] and fake.effects==1
    restored=broker.perform(restore['action_id']);broker.deliver(restored['receipt_id'])
    assert fake.effects==2 and fake.sddl==BEFORE
    assert not next(x for x in broker.views(cid) if x['receipt_id']==blocked['receipt_id'])['restore_available']
    with pytest.raises(ValueError,match='ALREADY_USED'):broker.perform(pending['action_id'])
    assert fake.effects==2


@pytest.mark.parametrize('change',['digest','sid','stale_revision','expired'])
def test_native_ready_wrong_binding_or_stale_parent_never_sends_apply(system,change):
    broker,fake,cid,_=system;pending=request(system)
    def mutation(op,ready):
        if change=='digest':ready['operation_digest']='f'*64
        elif change=='sid':ready['operator_sid']='S-1-5-21-9999'
        elif change=='stale_revision':
            path=cm.case_path(broker.config.cases_dir,cid);state=cm.read_json(path);state['revision']+=1;cm.write_atomic(path,state)
        else:op['expires_at']='2020-01-01T00:00:00+00:00'
    fake.ready_change=mutation
    with pytest.raises(Exception):broker.perform(pending['action_id'])
    assert fake.effects==0
    with broker.store.transaction() as db:assert db.execute('SELECT COUNT(*) FROM lab_intents').fetchone()[0]==0


def test_lost_result_requires_read_only_recovery_never_replay_or_clear_lease(system):
    broker,fake,_,_=system;pending=request(system);fake.lose_result=True
    with pytest.raises(EOFError):broker.perform(pending['action_id'])
    assert fake.effects==1
    recovered=broker.recovery(pending['action_id'])
    assert recovered['state']=='LAB_RECOVERY_REQUIRED' and recovered['matches_planned_after'] and not recovered['automatic_reapply']
    with pytest.raises(ValueError,match='ALREADY_USED'):broker.perform(pending['action_id'])
    with broker.store.transaction() as db:
        assert db.execute('SELECT COUNT(*) FROM lab_leases').fetchone()[0]==1
        assert db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0]==0
    assert fake.effects==1


@pytest.mark.parametrize('field',['mode','authentication_method','event_nonce','session_result_digest','after_sddl','target_execute_allowed'])
def test_lab_receipt_and_d8_reject_contradictory_or_mock_service_claims(system,field):
    broker,_,cid,keys=system;receipt=broker.perform(request(system)['action_id']);bad=copy.deepcopy(receipt)
    if field=='mode':bad['mode']='MOCK'
    elif field=='authentication_method':bad['approval_event']['authentication_method']='WINDOWS_LOGONUSER'
    elif field=='event_nonce':bad['approval_event']['nonce']='f'*64
    elif field=='session_result_digest':bad['outcome']['operation_digest']='f'*64
    elif field=='after_sddl':bad['outcome']['after_sddl']=BEFORE
    else:bad['outcome']['target_execute_allowed']=True
    with pytest.raises(ValueError):validate_receipt(bad)
    state=cm.read_json(cm.case_path(broker.config.cases_dir,cid))
    with pytest.raises(ValueError):ResponseAuditSigner(keys).historical_receipt_envelope(state,bad)


def test_same_request_concurrent_start_is_one_node_c_transition(system):
    broker,_,cid,_=system
    with ThreadPoolExecutor(2) as pool:results=list(pool.map(lambda _:request(system),range(2)))
    assert results[0]['action_id']==results[1]['action_id']
    state=cm.read_json(cm.case_path(broker.config.cases_dir,cid))
    assert len(state['action_history'])==1 and state['action_history'][0]['action']=='START_INVESTIGATION'
    with pytest.raises(ValueError):request(system,'ROLLBACK_BLOCK_EXECUTION','RCP-'+'a'*32)


def test_concurrent_perform_claims_confirmation_once_and_never_double_applies(system):
    broker,fake,_,_=system;pending=request(system);entered,release=threading.Event(),threading.Event()
    original=fake.confirm
    def delayed(*args):entered.set();assert release.wait(3);return original(*args)
    fake.confirm=delayed
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(broker.perform,pending['action_id']);assert entered.wait(2)
        with pytest.raises(ValueError,match='ALREADY_USED'):broker.perform(pending['action_id'])
        release.set();receipt=future.result(timeout=3)
    assert fake.effects==1 and receipt['status']=='LAB_BLOCKED_ACCESSCHECK_VERIFIED'


def test_restart_unfinished_intent_retains_lease_and_read_only_recovery(system):
    broker,fake,_,keys=system;pending=request(system);fake.lose_result=True
    with pytest.raises(EOFError):broker.perform(pending['action_id'])
    restarted=LabControl(broker.config,broker.registration,fake,keys)
    assert restarted.recovery(pending['action_id'])['intent_state']=='RECOVERY_REQUIRED'
    with pytest.raises(ValueError,match='ALREADY_USED'):restarted.perform(pending['action_id'])
    assert fake.effects==1


@pytest.mark.parametrize('failure',['NEEDS_CONTEXT','CLOSED','UNVERIFIED'])
def test_non_ready_context_closed_or_unverified_refused_before_start_transition(system,failure):
    broker,fake,cid,_=system;path=cm.case_path(broker.config.cases_dir,cid);state=cm.read_json(path)
    # Negative fixture only: these states must not be silently promoted by lab.
    if failure=='UNVERIFIED':state['target_ref']['verified_digest']=None
    else:state['lifecycle_status']=failure
    cm.write_atomic(path,state)
    with pytest.raises(ValueError):request(system)
    assert cm.read_json(path)['action_history']==[] and fake.effects==0


def test_transition_revision_race_is_rejected_without_operation_or_effect(system,monkeypatch):
    from orchestrator.case_bridge import CaseBridge
    broker,fake,cid,_=system;original=CaseBridge.start_manual_lab_investigation
    def race(self,path,**kwargs):
        result=original(self,path,**kwargs)
        cm.apply_update(path,'action',{'event_id':'OTHER-NOTE','action':'NOTE','actor':'fixture','reason':'concurrent update'},expected_revision=result['revision'])
        return result
    monkeypatch.setattr(CaseBridge,'start_manual_lab_investigation',race)
    with pytest.raises(ValueError,match='CASE_CHANGED'):request(system)
    assert fake.effects==0
    with broker.store.transaction() as db:assert db.execute('SELECT COUNT(*) FROM operations').fetchone()[0]==0


def test_actual_fast_ready_case_can_enter_lab_without_raw_lifecycle_mutation(system):
    import os,shutil
    from dacn import mvp
    from dacn.investigation import MODEL_PATH
    benign=Path(r'C:\Windows\System32\notepad.exe')
    if os.name!='nt' or not benign.is_file() or not MODEL_PATH.is_file():pytest.skip('installed benign Windows PE + locked detector required')
    broker,fake,_,_=system;shutil.copyfile(benign,fake.path)
    scanned=mvp.scan_file_fast(broker.config,str(fake.path))
    assert scanned['overall_status']=='COMPLETED' and scanned['agent_status']=='DEFERRED'
    cid=scanned['case_id'];path=cm.case_path(broker.config.cases_dir,cid)
    assert cm.read_json(path)['lifecycle_status']=='READY_FOR_INVESTIGATION'
    before=cm.read_json(path)['revision']
    pending=broker.request(cid,'BLOCK_FILE_EXECUTION',idempotency_key='actual-fast-lab-request-0001')
    state=cm.read_json(path)
    assert state['revision']==before+1 and state['lifecycle_status']=='INVESTIGATING'
    assert sum(x['action']=='START_INVESTIGATION' for x in state['action_history'])==1
    receipt=broker.perform(pending['action_id']);broker.deliver(receipt['receipt_id'])
    assert fake.effects==1  # HOST_FAKE_OS; actual detector/Node B/D9 only.


def test_lab_http_guard_allowlist_and_restore_status_no_os(system,running,cfg):
    broker,fake,cid,_=system;make_scan(cfg,case_id=cid,path=str(fake.path))
    api,req,token,port=running();api._lab_control=broker
    headers={'Origin':f'http://127.0.0.1:{port}','X-DACN-Token':token,'Content-Type':'application/json'}
    body={'case_id':cid,'action':'BLOCK_FILE_EXECUTION','idempotency_key':'lab-http-request-0001','restores_receipt_id':None}
    def post(path,body,**extra):return req('POST',path,{**headers,**extra},json.dumps(body).encode())
    path='/api/v2/lab/request'
    assert post(path,body,**{'X-DACN-Token':'bad'})[0].status==403
    assert post(path,body,Origin='http://foreign.invalid')[0].status==403
    assert req('POST',path,headers,json.dumps(body).encode(),host='foreign.invalid')[0].status==403
    assert post(path,{**body,'approved':True})[0].status==400
    assert post(path,{**body,'native_result':{'status':'VERIFIED'}})[0].status==400
    assert req('POST',path,headers,b' '*4097)[0].status==400
    response,pending=post(path,body);assert response.status==202 and fake.effects==0
    response,result=post('/api/v2/lab/perform',{'action_id':pending['lab']['action_id']})
    assert response.status==202 and result['receipt']['mode']=='LAB_REAL' and fake.effects==1
    assert req('GET','/api/v2/lab')[1]['actions'][0]['restore_available']
    api.shutdown()


def test_readonly_lab_snapshot_reload_does_not_build_helper_or_keys(system,monkeypatch):
    from dacn.web.api import Api
    from response.control import lab
    broker,_,cid,_=system;pending=request(system)
    def denied(*_):pytest.fail('read-only view must not build helper or D8 keys')
    monkeypatch.setattr(lab,'build_lab_helper',denied);monkeypatch.setattr(lab,'DpapiKeyProvider',denied)
    view=Api(broker.config).lab_view(cid)
    assert view['actions'][0]['action_id']==pending['action_id']
