#!/usr/bin/env python3
"""Two supervised owned-local assessments and one attributed SIGTERM injection.
No remote target argument, automatic retry, service purchase or external scan.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import uuid
from accept_phase58 import BASE,request,session

ROOT=Path(__file__).resolve().parents[3]
DEST=ROOT/'docs/stability-evidence'


def main():
    DEST.mkdir(parents=True,exist_ok=True);cycle={'cycleId':uuid.uuid4().hex,'driverPid':os.getpid(),'automaticRetry':False,'runs':[]}
    client=session();deadline=time.monotonic()+40
    while request(client,'/api/v1/info')[0]!=200:
        if time.monotonic()>deadline:raise RuntimeError('candidate unavailable')
        time.sleep(.5)
    assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    def state(rid):
        code,_,raw=request(client,'/api/v1/hex/workspace/runs/'+rid+'/lab');assert code==200
        return json.loads(raw)['data']
    for index in [1,2,3]:
        dest=DEST/('repeat-'+str(index) if index<3 else 'sigterm');dest.mkdir(parents=True,exist_ok=True)
        env={**os.environ,'HEXB_ACCEPTANCE_EVIDENCE_DIR':str(dest),'HEXB_ACCEPTANCE_LABEL':'Release stabilization owned fixture '+str(index)}
        record=dest/'supervisor.json';log=dest/'harness.log'
        with log.open('w') as output:
            proc=subprocess.Popen(['/usr/bin/python3','-u',str(ROOT/'deploy/hexbounty/scripts/harness_runner.py'),'local-acceptance','--record',str(record)],cwd=ROOT,env=env,stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                if index==3:
                    deadline=time.monotonic()+90
                    while time.monotonic()<deadline:
                        if 'Planning ordered local workflow' in log.read_text() and (dest/'run.json').exists():
                            rid=json.loads((dest/'run.json').read_text())['runId'];current=state(rid)
                            if current.get('modelBusy') and any(p['status']=='running' for p in current['plans']):break
                        if proc.poll()is not None:raise RuntimeError('fault job exited before injection')
                        time.sleep(.1)
                    else:raise RuntimeError('no owned active plan available for signal injection')
                    os.kill(proc.pid,signal.SIGTERM)
                deadline=time.monotonic()+650
                while proc.poll()is None:
                    if time.monotonic()>deadline:raise RuntimeError('outer stability budget exceeded')
                    time.sleep(.2)
                receipt=json.loads(record.read_text());rid=json.loads((dest/'run.json').read_text())['runId']
                assert receipt['groupCleanupComplete'] and not receipt['automaticRetry']
                cleanup=json.loads((dest/'cleanup.json').read_text());assert cleanup['scopeRevocationAcknowledged'] and cleanup['fixtureClosed']
                if index<3:
                    assert proc.returncode==0 and receipt['reason']=='completed',receipt
                    pipeline=json.loads((dest/'pipeline.json').read_text());assert pipeline['harnessExecutionId']==receipt['executionId']
                    result={'runId':rid,'reportId':pipeline['reportId'],'executionId':receipt['executionId'],'exitCode':proc.returncode,'reason':receipt['reason'],'exports':pipeline['exports']}
                else:
                    assert proc.returncode==143 and receipt['reason']=='external_signal',receipt
                    event=next(e for e in receipt['events'] if e['event']=='received_signal');assert event['senderPid']==os.getpid() and event['senderUid']==os.getuid()
                    deadline=time.monotonic()+15
                    while True:
                        current=state(rid)
                        if not current.get('modelBusy') and not any(p['status']=='running' for p in current['plans']):break
                        assert time.monotonic()<deadline,'revocation did not release owned inference';time.sleep(.2)
                    assert not current['connection']['connected'];assert not any(op['status']=='running' for op in current['operations'])
                    result={'runId':rid,'executionId':receipt['executionId'],'exitCode':proc.returncode,'reason':receipt['reason'],'observedSenderPid':event['senderPid'],'expectedSenderPid':os.getpid(),'revocationReleasedInference':True,'reportGenerated':False}
                cycle['runs'].append(result);(DEST/'cycle.json').write_text(json.dumps(cycle,indent=2)+'\n');print(json.dumps(result),flush=True)
            finally:
                if proc.poll()is None:
                    proc.terminate()
                    try:proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
    print('Stability cycle PASS; remote NOT RUN',flush=True)

if __name__=='__main__':main()
