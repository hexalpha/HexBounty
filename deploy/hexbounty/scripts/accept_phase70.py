#!/usr/bin/env python3
"""Real candidate delegated modes on owned loopback fixtures; never remote."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from accept_phase58 import request,session,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from owned_fixture import OwnedFixtures
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/phase70-evidence')))

def main():
    DEST.mkdir(parents=True,exist_ok=True);client=session()
    deadline=time.monotonic()+60
    while request(client,'/api/v1/info')[0]!=200:
        assert time.monotonic()<deadline,'candidate startup deadline';time.sleep(.5)
    assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    def call(path,data=None,codes=(200,)):
        code,_,raw=request(client,'/api/v1/hex/workspace'+path,data,timeout=90)
        assert code in codes,(path,code,raw[:400]);return json.loads(raw).get('data')
    records=[]
    correlation=os.environ.get('HEXB_HARNESS_EXECUTION_ID')
    with tempfile.TemporaryDirectory(prefix='hex70-owned-') as folder:
        fixture=OwnedFixtures(folder)
        try:
            for mode in ['MANUAL','ASSISTED','AUTONOMOUS']:
                run=call('/runs',{'program':'Phase 7.0 '+mode+' isolated acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1','fixture.test'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Explicit operator authorization of these owned isolated fixtures only. No external target or data-sharing authorization.'},(201,))
                rid=run['id'];root='/runs/'+rid+'/lab';scope=fixture.scope();scope.update(initialAuthorization=True,executionMode=mode)
                # Limit model capabilities to two actual fixture tools in this test.
                scope['methods']=['lab_curl','lab_dig'];scope['toolDefaults']={key:value for key,value in scope['toolDefaults'].items() if key in scope['methods']}
                scope.pop('passiveProxyPort');scope.pop('passiveSourcesConfirmed')
                lease=call(root+'/scope',scope,(201,));record={'harnessExecutionId':correlation,'mode':mode,'runId':rid,'scopeId':lease['scopeId'],'ports':scope['ports'],'operations':[]};records.append(record)
                (DEST/'delegated-progress.json').write_text(json.dumps(records,indent=2)+'\n')
                try:
                    print('Owned fixture '+mode+' run '+rid,flush=True)
                    if mode=='MANUAL':
                        op=call(root+'/operations',{'tool':'lab_curl','port':fixture.http.server_port,'scheme':'http','path':'/'},(201,))
                        output=call(root+'/operations/'+op['id']+'/launch',{})
                        assert output['status']=='complete',output
                        replay=call(root+'/operations/'+op['id']+'/launch',{});assert replay['replayed']
                        record['operations']=[output]
                        call(root+'/report/draft',{},(200,201))
                    else:
                        start=time.monotonic()
                        pending=call(root+'/plan',{'objective':f'Use exactly two steps: lab_curl HTTP headers on port {fixture.http.server_port}, scheme http, path /; then lab_dig on controlled DNS port {fixture.dns.server_address[1]}, depending on step zero. No other operations.','maxTasks':2,'mode':'semi-automatic'},(202,))
                        deadline=time.monotonic()+255
                        while True:
                            state=call(root);entry=next(item for item in state['plans'] if item['id']==pending['planId'])
                            if entry['status']!='running':break
                            assert time.monotonic()<deadline,'planning deadline';time.sleep(.5)
                        assert entry['status']=='complete' and not entry['data'].get('error') and not entry['data'].get('proposalError'),entry
                        record['modelPlanningSeconds']=round(time.monotonic()-start,3);record['planId']=pending['planId'];record['plan']=entry
                        if mode=='ASSISTED':
                            assert state['automation']['status']=='awaiting_plan_approval',state
                            assert all(op['status']=='proposed' for op in state['operations'])
                            body={'action':'approve_plan','planId':pending['planId'],'fingerprint':'invalid'}
                            call(root+'/assessment',body,(400,));body['fingerprint']=state['automation']['planFingerprint'];call(root+'/assessment',body)
                        deadline=time.monotonic()+120
                        while True:
                            state=call(root);status=state['automation']['status']
                            if status in ['complete','failed','cancelled']:break
                            assert time.monotonic()<deadline,('driver deadline',state);time.sleep(.5)
                        assert status=='complete',state
                        record['operations']=[call(root+'/operations/'+step['id']) for step in state['automation']['steps']]
                        assert len(record['operations'])==2 and all(op['status']=='complete' for op in record['operations']),record
                    deadline=time.monotonic()+15
                    while True:
                        state=call(root)
                        if state.get('latestReportId'):break
                        assert time.monotonic()<deadline,'draft report not persisted';time.sleep(.5)
                    record['reportId']=state['latestReportId'];record['exports']={}
                    for fmt in ['json','markdown','html']:
                        code,_,raw=request(client,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt)
                        assert code==200 and raw
                        assert b'DRAFT' in raw,raw[:100]
                        name=mode.lower()+'-report.'+{'json':'json','markdown':'md','html':'html'}[fmt];(DEST/name).write_bytes(raw)
                        record['exports'][fmt]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
                    for op in record['operations']:assert op['result'].get('evidenceId') and op['result'].get('evidenceChecksum'),op
                    (DEST/'delegated-progress.json').write_text(json.dumps(records,indent=2)+'\n')
                finally:record['scopeRevoked']=bool(call(root+'/scope/revoke',{'scopeId':lease['scopeId']})['revoked'])
        finally:fixture.close()
    audit=Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl';events=[json.loads(line) for line in audit.read_text().splitlines()]
    for record in records:
        counts={op['id']:sum(e.get('action')=='lab.started' and e.get('operationId')==op['id'] for e in events) for op in record['operations']};assert all(v==1 for v in counts.values()),counts;record['dispatchCounts']=counts
    (DEST/'delegated.json').write_text(json.dumps({'environment':'owned-loopback-only','remote':'NOT RUN','assessments':records},indent=2)+'\n')
    print(json.dumps({'assessments':len(records),'toolsExecuted':sum(len(r['operations']) for r in records),'reports':[r['reportId'] for r in records],'exports':9,'duplicateDispatches':0,'remote':'NOT RUN'}),flush=True)
if __name__=='__main__':main()
