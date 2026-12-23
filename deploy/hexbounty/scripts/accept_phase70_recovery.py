#!/usr/bin/env python3
"""Owned-fixture pause/drain, app restart/resume and explicit manual cancellation."""
import concurrent.futures
import json
from pathlib import Path
import subprocess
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
    with tempfile.TemporaryDirectory(prefix='hex70-recovery-') as directory:
        f=OwnedFixtures(directory);scope_id=None;root=None;record={}
        try:
            run=call('/runs',{'program':'Phase 7.0 restart and cancellation fixture','target':'127.0.0.1','allowedAssets':['127.0.0.1','fixture.test'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Owned isolated fixture only; pause, restart, explicit resume and cancellation authorized.'},(201,))
            record['runId']=run['id'];root='/runs/'+run['id']+'/lab';scope=f.scope();scope.update(initialAuthorization=True,executionMode='AUTONOMOUS');scope['methods']=['lab_curl','lab_dig'];scope['toolDefaults']={k:v for k,v in scope['toolDefaults'].items() if k in scope['methods']};scope['toolDefaults']['lab_curl']['path']='/slow';scope.pop('passiveProxyPort');scope.pop('passiveSourcesConfirmed')
            scope_id=call(root+'/scope',scope,(201,))['scopeId']
            pid=call(root+'/plan',{'objective':'Perform exactly two ordered steps: lab_curl headers using the configured slow HTTP preset, then lab_dig using controlled DNS.','maxTasks':2,'mode':'automatic'},(202,))['planId'];record['planId']=pid
            deadline=time.monotonic()+255
            while True:
                state=call(root)
                if any(o['status']=='running' for o in state['operations']):break
                assert state['automation']['status'] not in ['failed','complete'],state
                assert time.monotonic()<deadline;time.sleep(.1)
            call(root+'/assessment',{'action':'pause'});record['pausedWhileActive']=True
            deadline=time.monotonic()+15
            while True:
                state=call(root)
                if not any(o['status']=='running' for o in state['operations']):break
                assert time.monotonic()<deadline;time.sleep(.1)
            assert state['automation']['status']=='paused' and any(o['status']=='proposed' for o in state['operations']),state
            completed=[o for o in state['operations'] if o['status']=='complete'];assert len(completed)==1
            record['completedBeforeRestart']=completed[0]['id']
            subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase70.yml','restart','app'],capture_output=True,check=True)
            deadline=time.monotonic()+60
            while request(c,'/api/v1/info')[0]!=200:
                assert time.monotonic()<deadline;time.sleep(.5)
            assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
            state=call(root);assert state['automation']['status']=='paused';assert len([o for o in state['operations'] if o['status']=='complete'])==1
            record['restartDidNotRedispatch']=True;call(root+'/assessment',{'action':'resume'})
            deadline=time.monotonic()+90
            while (state:=call(root))['automation']['status']!='complete':
                assert state['automation']['status']!='failed',state;assert time.monotonic()<deadline;time.sleep(.3)
            record['resumedToCompletion']=True;record['operations']=[call(root+'/operations/'+o['id']) for o in state['operations']]
            deadline=time.monotonic()+10
            while not (state:=call(root)).get('latestReportId'):
                assert time.monotonic()<deadline;time.sleep(.3)
            record['reportId']=state['latestReportId'];record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':scope_id})['revoked'];scope_id=None
            # New explicit operator scope, not a replay of any old operation.
            scope.update(executionMode='MANUAL');scope_id=call(root+'/scope',scope,(201,))['scopeId']
            op=call(root+'/operations',{'tool':'lab_curl','port':f.http.server_port,'path':'/slow'},(201,))
            while (wait:=call(root).get('nextStartAt',0)-time.time())>0:time.sleep(min(wait+.1,1))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                job=pool.submit(call,root+'/operations/'+op['id']+'/launch',{})
                deadline=time.monotonic()+5
                while call(root+'/operations/'+op['id'])['status']!='running':
                    if job.done():raise AssertionError(('manual command finished before cancellation',job.result()))
                    assert time.monotonic()<deadline;time.sleep(.05)
                call(root+'/assessment',{'action':'cancel'});output=job.result(timeout=10);assert output['status']=='cancelled',output
            record['cancelledOperation']=output;call(root+'/operations/'+op['id']+'/launch',{},(400,))
            audit=[json.loads(line) for line in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
            ids=[op['id'] for op in record['operations']]+[output['id']];record['dispatchCounts']={oid:sum(e.get('action')=='lab.started' and e.get('operationId')==oid for e in audit) for oid in ids};assert all(n==1 for n in record['dispatchCounts'].values())
        finally:
            if scope_id and root:record['finalScopeRevoked']=call(root+'/scope/revoke',{'scopeId':scope_id})['revoked']
            f.close();(DEST/'recovery.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps({k:v for k,v in record.items() if k not in ['operations','cancelledOperation']}),flush=True)
if __name__=='__main__':main()
