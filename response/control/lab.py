"""Same-user benign VM lab coordinator; no service/CaseIO or production AV claim.

Python owns D4/D8 intent and D9 audit. Native owns confirmation and NTFS effects.
SQLite never spans an OS mutation. Lost/uncertain effects require inspection;
no restart, receipt retry or recovery path can automatically apply again.
"""
import copy
from datetime import datetime,timedelta,timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import uuid

import case_manager as cm
from orchestrator.case_bridge import CaseBridge
from orchestrator.trust import DpapiKeyProvider,LabConfirmationService,ResponseAuditSigner
from .contract import canonical,fingerprint,typed_id,validate_receipt
from .lab_contract import VERSION,validate_operation
from .lab_client import build_lab_helper
from .store import ControlStore


def _new(prefix):return prefix+'-'+uuid.uuid4().hex


def from_home(config):
    directory=config.home/'lab-control'
    registration_path=directory/'registration.json'
    with registration_path.open('rb') as handle:raw=handle.read(262145)
    if len(raw)>262144:raise ValueError('LAB_REGISTRATION_BUDGET')
    registration=json.loads(raw)
    client=build_lab_helper(directory/'helper')
    keys=DpapiKeyProvider(directory/'d8-user.dpapi')
    return LabControl(config,registration,client,keys)


def read_snapshot(config,cid=None):
    """Read-only UI history. Receipt signatures are rechecked only on D8 POST.

    Does not build a helper, create a store/key, or open a confirmation dialog.
    """
    directory=config.home/'lab-control';path=directory/'control.sqlite3'
    configured=(directory/'registration.json').is_file()
    actions=[]
    if path.is_file():
        db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True);db.row_factory=sqlite3.Row
        try:actions=LabControl._views(db,cid)
        finally:db.close()
    return {'mode':'LAB_REAL' if configured else 'UNAVAILABLE','configured':configured,'validation':'VM_EFFECT_NOT_RUN',
        'actions':actions,'reason':'LAB_REAL cần VM lành tính, thư mục riêng thuộc tài khoản hiện tại và manifest đã đăng ký. Không dùng service, không tự nâng quyền.',
        'receipt_signature_rechecked':False}


class LabControl:
    mode='LAB_REAL'
    def __init__(self,config,registration,client,key_provider):
        self.config,self.registration,self.client=config,copy.deepcopy(registration),client
        self.store=ControlStore(config.home/'lab-control'/'control.sqlite3')
        self.__keys=key_provider;self.__audit=ResponseAuditSigner(key_provider);self.__confirmation=LabConfirmationService()
        with self.store.transaction() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS lab_intents (action_id TEXT PRIMARY KEY,intent_id TEXT UNIQUE NOT NULL,
                    file_key TEXT NOT NULL,receipt_id TEXT UNIQUE NOT NULL,approval TEXT NOT NULL,state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS lab_leases (file_key TEXT PRIMARY KEY,action_id TEXT UNIQUE NOT NULL);
                CREATE TABLE IF NOT EXISTS lab_blocks (file_key TEXT PRIMARY KEY,receipt_id TEXT UNIQUE NOT NULL);
                CREATE TABLE IF NOT EXISTS lab_signatures (receipt_id TEXT PRIMARY KEY,signature TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS lab_starts (idem TEXT PRIMARY KEY,semantic TEXT NOT NULL,base_revision INTEGER NOT NULL,
                    event_id TEXT UNIQUE NOT NULL,reason TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS lab_intent_body_immutable BEFORE UPDATE OF action_id,intent_id,file_key,receipt_id,approval ON lab_intents
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_LAB_INTENT'); END;
                CREATE TRIGGER IF NOT EXISTS lab_signature_immutable BEFORE UPDATE ON lab_signatures
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_LAB_SIGNATURE'); END;
            ''')
        # Do not steal a live parent's lease. Any unresolved intent remains
        # visibly incomplete; it is never replayed, even in another process.

    def _case(self,cid,*,allow_ready=False):
        path=cm.case_path(self.config.cases_dir,cid)
        with path.open('rb') as handle:raw=handle.read(8*1024*1024+1)
        if len(raw)>8*1024*1024:raise ValueError('LAB_CASE_BUDGET')
        state=cm.validate_case(json.loads(raw))
        allowed=('INVESTIGATING','AWAITING_APPROVAL','READY_FOR_INVESTIGATION') if allow_ready else ('INVESTIGATING','AWAITING_APPROVAL')
        if state['lifecycle_status'] not in allowed or (state.get('assessment') or {}).get('validity')=='STALE_CONFLICT':raise ValueError('LAB_CASE_NOT_OPEN')
        return state

    @staticmethod
    def _row(row):
        if row is None:raise ValueError('UNKNOWN_LAB_ACTION')
        op=validate_operation(json.loads(row['payload']))
        if fingerprint(op)!=row['digest']:raise ValueError('LAB_OPERATION_TAMPERED')
        return op

    @staticmethod
    def _file_key(op):return fingerprint({k:op['identity'][k] for k in ('volume_id','file_id')})

    def _signature(self,receipt):return hmac.new(self.__keys.approval_key(),canonical(receipt).encode(),hashlib.sha256).hexdigest()

    def receipt(self,rid):
        typed_id(rid,'RCP')
        with self.store.transaction() as db:
            row=db.execute('SELECT r.*,s.signature FROM receipts r JOIN lab_signatures s USING(receipt_id) WHERE receipt_id=?',(rid,)).fetchone()
            if not row:raise ValueError('LAB_RECEIPT_NOT_FOUND')
            receipt=validate_receipt(json.loads(row['payload']))
            if receipt['schema_version']!=VERSION or fingerprint(receipt)!=row['digest'] or not hmac.compare_digest(row['signature'],self._signature(receipt)):raise ValueError('LAB_RECEIPT_TAMPERED')
            return receipt

    def request(self,cid,action,*,idempotency_key,restores_receipt_id=None):
        if action not in ('BLOCK_FILE_EXECUTION','ROLLBACK_BLOCK_EXECUTION'):raise ValueError('LAB_D4_DEFAULT_DENY')
        if not isinstance(idempotency_key,str) or not 16<=len(idempotency_key)<=100:raise ValueError('LAB_IDEMPOTENCY_REQUIRED')
        path=cm.case_path(self.config.cases_dir,cid)
        with self.store.transaction() as db:
            old=db.execute('SELECT * FROM operations WHERE idempotency_key=?',(idempotency_key,)).fetchone()
            if old:
                op=self._row(old)
                if (op['case_id'],op['action'],op['restores_receipt_id'])!=(cid,action,restores_receipt_id):raise ValueError('LAB_IDEMPOTENCY_CONFLICT')
                return self._view(old)
        state=self._case(cid,allow_ready=True);ref=state['target_ref'];prior=None
        if ref['kind']!='FILE' or not ref.get('verified_digest'):raise ValueError('LAB_VERIFIED_TARGET_REQUIRED')
        if action=='ROLLBACK_BLOCK_EXECUTION':
            prior=self.receipt(restores_receipt_id)
            if prior['case_id']!=cid or prior['action']!='BLOCK_FILE_EXECUTION':raise ValueError('LAB_RESTORE_RECEIPT_MISMATCH')
        elif restores_receipt_id is not None:raise ValueError('LAB_BLOCK_CANNOT_RESTORE')
        observed=self.client.inspect(self.registration,ref['observed']['path'],action,prior['outcome'] if prior else None)
        identity={'root_id':self.registration['root']['root_id'],'volume_id':observed['identity']['volume_serial_64'],'file_id':observed['identity']['file_id'],
            'sha256':observed['sha256'],'target_sid':observed['target_sid'],'path':observed['target_path']}
        if prior and prior['identity']!=identity:raise ValueError('LAB_RESTORE_IDENTITY_CHANGED')
        op={'schema_version':'control-lab-operation-v1','action_id':_new('ACT'),'case_id':cid,'expected_revision':state['revision'],
            'action':action,'target_ref':copy.deepcopy(ref),'identity':identity,'target_sid':identity['target_sid'],
            'native_plan':{'before_sddl':observed['security_descriptor_sddl'],'after_sddl':observed['planned_after_sddl'],
                'restore_before_sddl':prior['outcome']['before_sddl'] if prior else None,'restore_blocked_sddl':prior['outcome']['after_sddl'] if prior else None},
            'restores_receipt_id':restores_receipt_id,'expires_at':(datetime.now(timezone.utc)+timedelta(seconds=120)).isoformat(),
            'nonce':secrets.token_hex(32),'policy_version':'manual-benign-lab-actions-v1'}
        validate_operation(op)  # D4/node-B identity and native lab scope BEFORE transition.
        semantic=fingerprint({'case_id':cid,'action':action,'restores_receipt_id':restores_receipt_id,'identity':identity,'target_ref':ref})
        with self.store.transaction() as db:
            marker=db.execute('SELECT * FROM lab_starts WHERE idem=?',(idempotency_key,)).fetchone()
            if marker and marker['semantic']!=semantic:raise ValueError('LAB_START_IDEMPOTENCY_CONFLICT')
            if state['lifecycle_status']=='READY_FOR_INVESTIGATION' and marker is None:
                event_id='LABSTART-'+fingerprint({'case_id':cid,'idempotency_key':idempotency_key})
                reason='MANUAL_LAB_REQUEST '+semantic
                db.execute('INSERT INTO lab_starts VALUES (?,?,?,?,?)',(idempotency_key,semantic,state['revision'],event_id,reason))
                marker=db.execute('SELECT * FROM lab_starts WHERE idem=?',(idempotency_key,)).fetchone()
        expected=state['revision']
        if marker:
            # No outer case lock here; Node C owns the action transition and CAS.
            result=CaseBridge().start_manual_lab_investigation(path,event_id=marker['event_id'],reason=marker['reason'],expected_revision=marker['base_revision'])
            expected=result['revision']
        with cm.locked_case(path):
            current=self._case(cid)
            if current['revision']!=expected or current['target_ref']!=ref:raise ValueError('LAB_CASE_CHANGED_DURING_REQUEST')
            op['expected_revision']=current['revision'];validate_operation(op)
            with self.store.transaction() as db:
                old=db.execute('SELECT * FROM operations WHERE idempotency_key=?',(idempotency_key,)).fetchone()
                if old:
                    saved=self._row(old)
                    if (saved['case_id'],saved['action'],saved['restores_receipt_id'])!=(cid,action,restores_receipt_id):raise ValueError('LAB_IDEMPOTENCY_CONFLICT')
                    return self._view(old)
                db.execute('INSERT INTO operations VALUES (?,?,?,?,?)',(op['action_id'],idempotency_key,canonical(op),fingerprint(op),'LAB_PENDING'))
                db.execute('INSERT INTO challenges VALUES (?,?,?,?,0)',(_new('CHL'),op['action_id'],op['nonce'],datetime.fromisoformat(op['expires_at']).timestamp()))
                return self._view(db.execute('SELECT * FROM operations WHERE action_id=?',(op['action_id'],)).fetchone())

    @staticmethod
    def _view(row):
        op=LabControl._row(row)
        return {'mode':'LAB_REAL','action_id':op['action_id'],'case_id':op['case_id'],'action':op['action'],'state':row['state'],
            'operation_digest':fingerprint(op),'expires_at':op['expires_at'],'target':op['identity'],'restores_receipt_id':op['restores_receipt_id']}

    def perform(self,action_id):
        typed_id(action_id,'ACT')
        with self.store.transaction() as db:
            row=db.execute('SELECT * FROM operations WHERE action_id=?',(action_id,)).fetchone();op=self._row(row)
            if row['state']!='LAB_PENDING':raise ValueError('LAB_ACTION_ALREADY_USED_OR_RECOVERY_REQUIRED')
            db.execute("UPDATE operations SET state='LAB_CONFIRMING' WHERE action_id=?",(action_id,))
        intent_id,rid,file_key=_new('LINT'),_new('RCP'),self._file_key(op)
        committed=False;session=None
        try:
            session,ready=self.client.confirm(self.registration,op,fingerprint(op))
            path=cm.case_path(self.config.cases_dir,op['case_id'])
            with cm.locked_case(path):
                state=self._case(op['case_id'])
                event=self.__confirmation.record_confirmation(state,op,ready)
                fresh=self.client.inspect(self.registration,op['identity']['path'],op['action'],
                    {'before_sddl':op['native_plan']['restore_before_sddl'],'after_sddl':op['native_plan']['restore_blocked_sddl']} if op['restores_receipt_id'] else None)
                if (fresh['identity']['volume_serial_64']!=op['identity']['volume_id'] or fresh['identity']['file_id']!=op['identity']['file_id']
                    or fresh['sha256']!=op['identity']['sha256'] or fresh['security_descriptor_sddl']!=op['native_plan']['before_sddl']):raise ValueError('LAB_IDENTITY_CHANGED_AFTER_CONFIRMATION')
                with self.store.transaction() as db:
                    row=db.execute('SELECT * FROM operations WHERE action_id=?',(action_id,)).fetchone()
                    challenge=db.execute('SELECT * FROM challenges WHERE action_id=?',(action_id,)).fetchone()
                    if row['state']!='LAB_CONFIRMING' or challenge['used'] or datetime.now(timezone.utc)>=datetime.fromisoformat(op['expires_at']):raise ValueError('LAB_CONFIRMATION_REPLAY_OR_EXPIRED')
                    active=db.execute('SELECT receipt_id FROM lab_blocks WHERE file_key=?',(file_key,)).fetchone()
                    if op['action']=='BLOCK_FILE_EXECUTION' and active:raise ValueError('LAB_ALREADY_BLOCKED')
                    if op['restores_receipt_id'] and (not active or active['receipt_id']!=op['restores_receipt_id']):raise ValueError('LAB_RESTORE_NOT_ACTIVE')
                    db.execute('INSERT INTO lab_leases VALUES (?,?)',(file_key,action_id))
                    db.execute('INSERT INTO lab_intents VALUES (?,?,?,?,?,?)',(action_id,intent_id,file_key,rid,canonical(event),'INTENT_DURABLE'))
                    db.execute('UPDATE challenges SET used=1 WHERE action_id=?',(action_id,))
                    db.execute("UPDATE operations SET state='LAB_INTENT_DURABLE' WHERE action_id=?",(action_id,))
                committed=True  # DB tx is CLOSED before any native SetDacl.
                session.write({'schema_version':'control-lab-apply-v1','operation_digest':fingerprint(op),'intent_id':intent_id})
                outcome=session.read(15)
            receipt={'schema_version':VERSION,'receipt_id':rid,'action_id':action_id,'action':op['action'],'case_id':op['case_id'],
                'target_ref':op['target_ref'],'identity':op['identity'],'approved_at_revision':op['expected_revision'],'approval_event':event,
                'operation_digest':fingerprint(op),'operation':op,'mode':'LAB_REAL',
                'status':'LAB_BLOCKED_ACCESSCHECK_VERIFIED' if op['action']=='BLOCK_FILE_EXECUTION' else 'LAB_RESTORED_ACCESSCHECK_VERIFIED',
                'verification_method':'WIN32_ACCESSCHECK_CURRENT_USER_TOKEN','outcome':outcome,'restores_receipt_id':op['restores_receipt_id'],'recorded_at':cm.now()}
            validate_receipt(receipt);raw=canonical(receipt);sha=fingerprint(receipt)
            with self.store.transaction() as db:
                db.execute('INSERT INTO receipts VALUES (?,?,?,?)',(rid,action_id,sha,raw));db.execute('INSERT INTO lab_signatures VALUES (?,?)',(rid,self._signature(receipt)))
                db.execute('INSERT INTO outbox VALUES (?,?,?)',(rid,sha,raw))
                if op['action']=='BLOCK_FILE_EXECUTION':db.execute('INSERT INTO lab_blocks VALUES (?,?)',(file_key,rid))
                else:db.execute('DELETE FROM lab_blocks WHERE file_key=? AND receipt_id=?',(file_key,op['restores_receipt_id']))
                db.execute("UPDATE lab_intents SET state='RECEIPTED' WHERE action_id=?",(action_id,));db.execute("UPDATE operations SET state='LAB_RECEIPTED' WHERE action_id=?",(action_id,))
                db.execute('DELETE FROM lab_leases WHERE file_key=? AND action_id=?',(file_key,action_id))
            return receipt
        except BaseException:
            if committed:
                with self.store.transaction() as db:
                    db.execute("UPDATE lab_intents SET state='RECOVERY_REQUIRED' WHERE action_id=?",(action_id,))
                    db.execute("UPDATE operations SET state='LAB_RECOVERY_REQUIRED' WHERE action_id=?",(action_id,))
            else:
                with self.store.transaction() as db:db.execute("UPDATE operations SET state='LAB_CANCELLED' WHERE action_id=?",(action_id,))
            raise
        finally:
            if session is not None:session.close()

    def views(self,cid=None):
        with self.store.transaction() as db:
            return self._views(db,cid)

    @staticmethod
    def _views(db,cid):
        rows=db.execute("SELECT * FROM operations WHERE (? IS NULL OR json_extract(payload,'$.case_id')=?) ORDER BY rowid DESC LIMIT 30",(cid,cid)).fetchall()
        result=[]
        for row in rows:
            item=LabControl._view(row)
            receipt=db.execute('SELECT receipt_id FROM receipts WHERE action_id=?',(row['action_id'],)).fetchone()
            item['receipt_id']=receipt['receipt_id'] if receipt else None
            item['audit_delivered']=bool(receipt and db.execute('SELECT 1 FROM delivery WHERE receipt_id=?',(receipt['receipt_id'],)).fetchone())
            op=LabControl._row(row);active=db.execute('SELECT receipt_id FROM lab_blocks WHERE file_key=?',(LabControl._file_key(op),)).fetchone()
            item['active_block']=bool(receipt and active and active['receipt_id']==receipt['receipt_id'] and op['action']=='BLOCK_FILE_EXECUTION')
            item['restore_available']=item['active_block']
            result.append(item)
        return result

    def deliver(self,rid):
        receipt=self.receipt(rid)
        result=CaseBridge().commit_response_receipt(cm.case_path(self.config.cases_dir,receipt['case_id']),receipt,signer=self.__audit)
        with self.store.transaction() as db:db.execute('INSERT OR IGNORE INTO delivery VALUES (?,?)',(rid,result['revision']))
        return result

    def recovery(self,action_id):
        """Read-only comparison. Never clears a lease, reapproves or applies."""
        typed_id(action_id,'ACT')
        with self.store.transaction() as db:
            row=db.execute('SELECT * FROM operations WHERE action_id=?',(action_id,)).fetchone();op=self._row(row)
            intent=db.execute('SELECT * FROM lab_intents WHERE action_id=?',(action_id,)).fetchone()
        observed=self.client.inspect(self.registration,op['identity']['path'],'RECOVERY_READ_ONLY')
        return {'mode':'LAB_REAL','action_id':action_id,'state':row['state'],'intent_state':intent['state'] if intent else None,
            'observed_sddl':observed['security_descriptor_sddl'],'matches_before':observed['security_descriptor_sddl']==op['native_plan']['before_sddl'],
            'matches_planned_after':observed['security_descriptor_sddl']==op['native_plan']['after_sddl'],'automatic_reapply':False}
