"""Opt-in loopback browser fixture. ALL scanning/AI/observations are MOCK_UI.

Writes only the explicit fresh output directory. It never runs a PE or model.
"""
import argparse
import json
import signal
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from dacn.config import AppConfig
from dacn.user_jobs import UserJobs
from dacn.watch import WatchManager
from dacn.web.api import Api
from dacn.web.server import DashboardServer,static_files,WEBUI
from tests.test_task12_web import make_case,py,REPORT
from dacn.investigation_jobs import JobManager


def main():
    parser=argparse.ArgumentParser();parser.add_argument("--output",required=True)
    output=Path(parser.parse_args().output).resolve();output.mkdir(parents=True,exist_ok=False)
    config=AppConfig.from_home(output/"home");folder=output/"inert-inputs";folder.mkdir()
    for name in ("sample.exe","slow.exe","error.dll","readme.txt"):(folder/name).write_text("MOCK_UI inert text; never executed")
    (folder/"subdir").mkdir();calls=[];calls_lock=threading.Lock()
    def record(item):
        with calls_lock:
            calls.append(item);(output/"calls.json").write_text(json.dumps(calls),encoding="utf-8")
    def scanner(cfg,path,*,fast=False,**_):
        record({"operation":"scan","path":Path(path).name,"fast":fast,"track":"MOCK_UI"})
        time.sleep(.7)
        if Path(path).name=="error.dll":raise PermissionError("MOCK_UI simulated file permission denied")
        cid=make_case(cfg,path=path);sid="SCAN-"+uuid.uuid4().hex[:16]
        row={"scan_id":sid,"source":"MOCK_UI","path":path,"case_id":cid,"scanned_at":"2026-12-06T12:00:00+00:00",
             "scan_mode":"FAST_T0" if fast else "FULL_V5","overall_status":"COMPLETED","detector_verdict":"benign",
             "effective_action":"MONITOR","triage_status":"NO_ALERT","t0_missing":[]}
        directory=cfg.home/"mvp"/"scans";directory.mkdir(parents=True,exist_ok=True)
        (directory/(sid+".json")).write_text(json.dumps(row),encoding="utf-8")
        return row
    def ai(cfg,cid,store,owner,cancelled):
        record({"operation":"AI","case_id":cid,"track":"MOCK_UI"})
        return JobManager(cfg.home,command=py("import time;time.sleep(1);"+REPORT % 0),timeout_s=10).run_claimed(cid,store,owner,cancelled)
    jobs=UserJobs(config,picker=lambda kind:str(folder/"sample.exe" if kind=="FILE" else folder),scanner=scanner,ai_runner=ai)
    class Producer:
        def __init__(self,payload,sink):
            self.sink=sink;self.metrics=SimpleNamespace(to_dict=lambda:{"events_emitted":1,"events_coalesced":0,"dropped_queue_full":0,"watcher_overflows":1})
            self.timer=None
        def start(self):
            def emit():self.sink.submit_candidate(SimpleNamespace(target_kind="FILE",candidate_id="MOCK-"+uuid.uuid4().hex,target_ref={"observed":{"path":str(folder/"sample.exe")}}))
            self.timer=threading.Timer(.3,emit);self.timer.start()
        def stop(self,**_):
            if self.timer:self.timer.cancel();self.timer.join(timeout=1)
            return self.metrics.to_dict()
    api=Api(config,ollama=lambda:{"reachable":True,"model":"MOCK_UI_NO_INFERENCE"})
    api._user_jobs=jobs;api._watches=WatchManager(jobs,factory=Producer)
    static=static_files()
    index=output/"fixture-index.html"
    index.write_text((WEBUI/"index.html").read_text(encoding="utf-8").replace("<footer>","<footer>MOCK_UI: synthetic scan/AI/watch; no native control. "),encoding="utf-8")
    static["/"]=static["/index.html"]=("text/html; charset=utf-8",index)
    server=DashboardServer(api,0,static=static)
    def stop(*_):threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGINT,stop);signal.signal(signal.SIGTERM,stop)
    print(json.dumps({"origin":"http://127.0.0.1:"+str(server.server_address[1]),"track":"MOCK_UI","pid":__import__("os").getpid()}),flush=True)
    try:server.serve_forever(poll_interval=.1)
    finally:server.server_close();api.shutdown()


if __name__=="__main__":main()
