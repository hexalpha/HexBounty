#!/usr/bin/env python3
"""Real bounded automatic follow-up covers an additional approved TLS capability."""
import json
import tempfile
import time
from accept_phase70 import session,request,BASE,OwnedFixtures,DEST

def main():
    DEST.mkdir(parents=True,exist_ok=True)
    c=session()
    deadline=time.monotonic()+60
    while request(c,'/api/v1/info')[0]!=200:
        assert time.monotonic()<deadline;time.sleep(.5)
    assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    def call(path,data=None,codes=(200,)):
        code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=90);assert code in codes,(path,code,raw[:300]);return json.loads(raw).get('data')
    record={};root=None;sid=None
    with tempfile.TemporaryDirectory(prefix='hex70-parallel-') as folder:
        f=OwnedFixtures(folder)
        try:
            run=call('/runs',{'program':'Phase 7.0 automatic evidence-based follow-up','target':'127.0.0.1','allowedAssets':['127.0.0.1','fixture.test'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'I authorize bounded non-destructive HTTP/DNS execution on these owned loopback fixtures, including two independent concurrent tasks.'},(201,))
            record['runId']=run['id'];root='/runs/'+run['id']+'/lab';scope=f.scope();scope.update(initialAuthorization=True,executionMode='AUTONOMOUS');scope['methods']=['lab_curl','lab_dig','lab_openssl'];scope['toolDefaults']={k:v for k,v in scope['toolDefaults'].items() if k in scope['methods']};scope['toolDefaults']['lab_curl']['path']='/slow';scope.pop('passiveProxyPort');scope.pop('passiveSourcesConfirmed');sid=call(root+'/scope',scope,(201,))['scopeId']
            pending=call(root+'/plan',{'objective':'Start with exactly two tasks, lab_curl HTTP headers using configured HTTP preset then lab_dig using controlled DNS. TLS coverage can follow after these observations.','maxTasks':2,'mode':'automatic','dependencyMode':'sequential'},(202,));record['planId']=pending['planId']
            deadline=time.monotonic()+255;seen_running=False
            while True:
                state=call(root)
                if any(o['status']=='running' for o in state['operations']):
                    current=call('/runs/'+run['id']);assert current['status']=='running' and current['currentPhase']=='recon',current;seen_running=True
                if state['automation']['status']=='failed':raise AssertionError(state)
                if state.get('latestReportId') and not any(p['status']=='running' for p in state['plans']):break
                assert time.monotonic()<deadline;time.sleep(.1)
            assert state['automation']['status']=='complete' and seen_running,state
            record['liveRunProgressVerified']=seen_running;record['operations']=[call(root+'/operations/'+o['id']) for o in state['operations']];assert len(record['operations'])==3
            assert {op['tool'] for op in record['operations']}=={'lab_curl','lab_dig','lab_openssl'},record
            assert len(state['plans'])==2 and all(p['status']=='complete' for p in state['plans']),state
            record['automaticFollowupPlans']=len(state['plans']);record['modelBudget']=state['budgets'];record['initialAuthorizationOnly']=True
            deadline=time.monotonic()+10
            while not (state:=call(root)).get('latestReportId'):
                assert time.monotonic()<deadline;time.sleep(.2)
            record['reportId']=state['latestReportId'];record['exports']={}
            import hashlib
            for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
                code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);assert code==200 and b'DRAFT' in raw
                (DEST/('followup-report.'+ext)).write_bytes(raw);record['exports'][fmt]=hashlib.sha256(raw).hexdigest()
        finally:
            if root and sid:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
            f.close();(DEST/'followup.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps({k:v for k,v in record.items() if k!='operations'}),flush=True)
if __name__=='__main__':main()
