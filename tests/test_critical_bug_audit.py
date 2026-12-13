import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import threading
import pytest
import case_manager as cm

@pytest.mark.skipif(os.name != 'nt', reason='Windows sharing violation regression')
def test_nodec_atomic_writer_survives_short_dashboard_read(tmp_path, monkeypatch):
    path = tmp_path / 'case.json'
    cm.write_atomic(path, {'revision': 1})
    attempted = threading.Event()
    replace = os.replace
    def observed(*args):
        attempted.set()
        return replace(*args)
    monkeypatch.setattr(os, 'replace', observed)
    with ThreadPoolExecutor(1) as pool:
        with path.open('rb') as reader:
            future = pool.submit(cm.write_atomic, path, {'revision': 2})
            assert attempted.wait(2)
            threading.Event().wait(0.05)  # keep handle open through first replace
            assert reader.read()
        future.result(timeout=3)
    assert cm.read_json(path) == {'revision': 2}

@pytest.mark.parametrize('code,retried', [(5, True), (6, True), (1, False)])
def test_store_wal_transition_retries_only_lock_errors(tmp_path, monkeypatch, code, retried):
    import sqlite3
    import dacn.work_lock as work
    connect = sqlite3.connect
    attempts = []
    class Connection:
        def __init__(self, inner): self.inner = inner
        def execute(self, query, *args):
            if query == 'PRAGMA journal_mode=WAL':
                attempts.append(query)
                if len(attempts) == 1:
                    exc = sqlite3.OperationalError('synthetic initialization failure')
                    exc.sqlite_errorcode = code
                    raise exc
            return self.inner.execute(query, *args)
        def close(self): self.inner.close()
    connections = []
    def connected(*args, **kwargs):
        inner = connect(*args, **kwargs)
        connections.append(inner)
        return Connection(inner) if len(connections) == 1 else inner
    monkeypatch.setattr(work.sqlite3, 'connect', connected)
    if retried:
        store = work.WorkStore(tmp_path)
        assert store.path.exists() and len(attempts) == 2
    else:
        with pytest.raises(sqlite3.OperationalError): work.WorkStore(tmp_path)
        assert len(attempts) == 1

@pytest.fixture(scope='module')
def prepared_benign(tmp_path_factory):
    from dacn.config import AppConfig
    from investigation_v4 import application_v5 as v5
    path = Path('C:/Windows/System32/notepad.exe')
    if not path.exists(): pytest.skip('Windows benign PE required')
    cfg = AppConfig.from_home(tmp_path_factory.mktemp('critical-ai'))
    t0 = v5.prepare_t0(cfg, file=str(path))
    if t0['stop'] is not None: pytest.fail(str(t0['stop']))
    return cfg, t0

@pytest.mark.parametrize('mode,kind', [('timeout','TIMEOUT'),('empty','OLLAMA'),('schema','VALIDATION'),('truncated','VALIDATION')])
def test_v52_failure_before_f2_has_no_judgments_and_no_success(prepared_benign, monkeypatch, mode, kind):
    import json
    from agent.planner import PlannerError, PlanResult
    from investigation_v4 import application_v5 as v5
    from dacn.investigation_reports import report_outcome
    cfg,t0 = prepared_benign
    monkeypatch.setattr(v5, 'prepare_t0', lambda *a, **kw: t0)
    class Failure:
        def decide(self, context):
            if mode == 'timeout': raise PlannerError('Ollama transport timed out')
            if mode == 'empty': raise PlannerError('Ollama returned empty content')
            if mode == 'truncated': return PlanResult('{}', 0, {'done_reason':'length'})
            return PlanResult('{invalid', 0, {'done_reason':'stop'})
    def unexpected_j(seed): pytest.fail('J must not run before F2')
    result = v5.investigate(cfg, case_id=t0['case_id'], planner=Failure(), j_planner_for_seed=unexpected_j)
    report = json.loads(Path(result['report_paths']['json']).read_text(encoding='utf-8'))
    outcome = report_outcome(report)
    assert report['final'] is None
    assert report['group_judgments']['status'] == 'NOT_RUN_NO_F2_REACHED'
    assert result['recommendation_action'] == 'MANUAL_REVIEW'
    assert outcome['state'] == 'FAILED' and outcome['failure_kind'] == kind

@pytest.mark.parametrize('version', ['investigation-v5.0','investigation-v5.1','investigation-v5.2'])
def test_bound_nonempty_invalid_authored_final_cannot_be_done(tmp_path, version):
    import json
    from dacn.config import AppConfig
    from tests.test_task12_web import make_case
    from dacn.investigation_reports import read_bound_report, report_outcome
    cfg = AppConfig.from_home(tmp_path / 'home')
    cid = make_case(cfg)
    state = cm.read_json(cm.case_path(cfg.cases_dir, cid))
    report = {'schema_version':version,'case_id':cid,'status':'FINISHED','failure':None,
              'final':{'garbage':True},'final_state':state,'final_revision':state['revision'],
              'effective_recommendation':{'flag_classes':{'blocking':[]}}}
    path = tmp_path / 'report.json'; path.write_text(json.dumps(report),encoding='utf-8')
    outcome = report_outcome(read_bound_report(path,state))
    assert outcome['state'] == 'FAILED' and outcome['failure_kind'] == 'VALIDATION'
    assert outcome['has_final'] is False
