#!/usr/bin/env python3
"""Explicit owned-loopback acceptance; fixture proxy never forwards externally."""
import concurrent.futures
import json
import os
import signal
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from accept_phase58 import request,session,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from owned_fixture import OwnedFixtures

DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/phase62-evidence')))

def cleanup_fixture(client,root,scope_id,fixture,dest):
    cleanup={'harnessExecutionId':os.environ.get('HEXB_HARNESS_EXECUTION_ID'),'scopeRevocationAcknowledged':not bool(root and scope_id),'fixtureClosed':False}
    try:
        if root and scope_id:
            try:
                code,_,_=request(client,'/api/v1/hex/workspace'+root+'/scope/revoke',{'scopeId':scope_id},timeout=3)
                cleanup['scopeRevocationAcknowledged']=code==200
                cleanup['revocationHTTPStatus']=code
            except Exception as error:cleanup['revocationErrorType']=type(error).__name__
        try:fixture.close();cleanup['fixtureClosed']=True
        except Exception as error:cleanup['fixtureErrorType']=type(error).__name__
    finally:(Path(dest)/'cleanup.json').write_text(json.dumps(cleanup,indent=2)+'\n')
    return cleanup

def main():
    DEST.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='hexb-phase62-owned-') as folder:
        fixture=OwnedFixtures(folder);client=session();scope_id=None;root=None
        try:
            deadline=time.monotonic()+40
            while request(client,'/api/v1/info')[0]!=200:
                assert time.monotonic()<deadline;time.sleep(.5)
            assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
            def call(path,data=None,codes=(200,)):
                code,_,raw=request(client,'/api/v1/hex/workspace'+path,data)
                assert code in codes,(path,code,raw[:300])
                body=json.loads(raw);return body.get('data',body)
            run=call('/runs',{'program':os.environ.get('HEXB_ACCEPTANCE_LABEL','Phase 6.2 owned fixture assessment'),'target':'127.0.0.1','allowedAssets':['127.0.0.1','fixture.test'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Owned controlled DNS/HTTP/TLS/passive fixture only. No forwarding, external source query or scan is authorized.'},(201,))
            rid=run['id'];root='/runs/'+rid+'/lab'
            print('Owned fixture run created: '+rid,flush=True)
            (DEST/'run.json').write_text(json.dumps({'runId':rid,'harnessExecutionId':os.environ.get('HEXB_HARNESS_EXECUTION_ID'),'environment':'owned-loopback-only'},indent=2)+'\n')
            scope=fixture.scope();scope['methods'].append('lab_httpx');scope['toolDefaults']['lab_httpx']={'port':fixture.http.server_port,'scheme':'http'}
            registered=call(root+'/scope',scope,(201,));scope_id=registered['scopeId']
            state=lambda:call(root)
            assert any(cap['name']=='lab_httpx' and cap['available'] for cap in state()['capabilities'])
            # Cancellation/resume consumes the same bounded inference budget.
            cancelled=call(root+'/plan',{'objective':'Propose four ordered observation steps with detailed rationales, without authorizing execution.','maxTasks':4,'mode':'manual'},(202,))
            call(root+'/plans/'+cancelled['planId']+'/cancel',{},(202,))
            deadline=time.monotonic()+35
            while state().get('modelBusy'):
                assert time.monotonic()<deadline,'cancelled inference did not release resources';time.sleep(.5)
            def plan(objective,tasks=2):
                pending=call(root+'/plan',{'objective':objective,'maxTasks':tasks,'mode':'semi-automatic'},(202,));deadline=time.monotonic()+255
                while time.monotonic()<deadline:
                    entry=next(p for p in state()['plans'] if p['id']==pending['planId'])
                    if entry['status']!='running':
                        assert entry['status']=='complete',entry
                        assert not entry['data'].get('proposalError'),entry
                        return entry['data']
                    time.sleep(.5)
                raise AssertionError('bounded inference did not terminate')
            print('Planning ordered local workflow',flush=True)
            first=plan(f'Use exactly two steps: lab_curl HTTP headers on port {fixture.http.server_port}, scheme http, path /; then lab_dig on controlled DNS port {fixture.dns.server_address[1]}, depending on step zero. Use only these tools and approved parameters.')
            proposals=first['proposals'];assert [p['tool'] for p in proposals]==['lab_curl','lab_dig'],first
            assert proposals[1]['dependsOn']==[proposals[0]['id']]
            results=[];last_start=[0.0]
            def approve(op):call(root+'/operations/'+op['id']+'/approve',{'fingerprint':op['fingerprint']})
            def pace():
                # Share the deployed host's global start budget across repeated
                # assessments. Read-only observation never grants a dispatch.
                ledger=Path.home()/'.config/hexbounty/kali-host-agent/labs/registry.sqlite'
                while True:
                    now=time.time()
                    with sqlite3.connect('file:'+str(ledger)+'?mode=ro',uri=True) as db:
                        starts=[r[0] for r in db.execute('SELECT started FROM operations WHERE started>? ORDER BY started',(now-60,))]
                    wait=max(0,last_start[0]+1.15-time.monotonic(),(starts[-1]+1.15-now) if starts else 0,(starts[0]+60.15-now) if len(starts)>=12 else 0)
                    if wait<=0:break
                    if wait>2:print('Waiting for shared host rate budget',flush=True)
                    time.sleep(min(wait,2))
                last_start[0]=time.monotonic()
            def execute(op,expected='complete'):
                pace();result=call(root+'/operations/'+op['id']+'/execute',{})
                assert result['status']==expected,result
                if expected=='complete':assert result['result']['exitCode']==0 and result['result']['observations'],result
                results.append(result);return result
            for op in proposals:
                call(root+'/operations/'+op['id']+'/execute',{},(400,));approve(op);execute(op)
            def propose(args):return call(root+'/operations',args,(201,))
            manual=[{'tool':'lab_openssl','port':fixture.https.server_port},{'tool':'lab_curl','port':fixture.https.server_port,'scheme':'https'},{'tool':'lab_httpx','port':fixture.http.server_port,'scheme':'http'},{'tool':'lab_subfinder'},{'tool':'lab_nuclei','port':fixture.http.server_port,'scheme':'http'}]
            for args in manual:
                op=propose(args);approve(op);execute(op)
            for result in results:
                call(root+'/operations/'+result['id']+'/review',{'disposition':'confirmed_observation','severity':'info','confidence':'high','note':'Verified actual output against owned controlled fixtures; this is an observation, not a confirmed exploitable vulnerability.'})
            # Failure -> evidence-aware replan. Existing HTTPx evidence must be reused.
            redirect=propose({'tool':'lab_curl','port':fixture.http.server_port,'path':'/redirect'});approve(redirect);execute(redirect,'blocked')
            print('Tool observations persisted; testing adaptive evidence reuse',flush=True)
            adaptive=plan(f'Review the persisted failure and observations. Recommend exactly one lab_httpx check on approved HTTP port {fixture.http.server_port}, scheme http. Reuse existing evidence and do not approve or repeat execution.',1)
            assert adaptive['proposals'][0]['reused'] is True,adaptive
            print('Testing cancellation and crash recovery',flush=True)
            # Actual running cancellation.
            slow=propose({'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow'});approve(slow);pace()
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                job=pool.submit(call,root+'/operations/'+slow['id']+'/execute',{})
                deadline=time.monotonic()+8
                while not any(op['id']==slow['id'] and op['status']=='running' for op in state()['operations']):
                    assert time.monotonic()<deadline;time.sleep(.05)
                call(root+'/operations/'+slow['id']+'/cancel',{},(202,));cancelled_result=job.result(timeout=12)
                assert cancelled_result['status']=='cancelled',cancelled_result
            # Kill only our active host assessment. systemd kills its process group;
            # the durable claim must become needs_review, never a second dispatch.
            crash=propose({'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow'});approve(crash);pace()
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                job=pool.submit(call,root+'/operations/'+crash['id']+'/execute',{},(200,400,500))
                deadline=time.monotonic()+8
                while not any(op['id']==crash['id'] and op['status']=='running' for op in state()['operations']):
                    assert time.monotonic()<deadline;time.sleep(.05)
                with sqlite3.connect('file:/path/to/hexbounty-state/kali-host-agent/labs/registry.sqlite?mode=ro',uri=True) as db:
                    assert db.execute("SELECT id FROM operations WHERE status='running'").fetchall()==[(crash['id'],)]
                subprocess.run(['systemctl','--user','kill','--signal=SIGKILL','--kill-whom=all','hexbounty-kali-host-agent'],check=True)
                job.result(timeout=12)
            deadline=time.monotonic()+20
            while True:
                code,_,raw=request(client,'/api/v1/hex/workspace'+root)
                if code==200:
                    current=json.loads(raw)['data'];recovered=next(op for op in current['operations'] if op['id']==crash['id'])
                    if recovered['status']=='needs_review':break
                assert time.monotonic()<deadline;time.sleep(.5)
            replay=call(root+'/operations/'+crash['id']+'/execute',{});assert replay['replayed'] and replay['status']=='needs_review'
            call(root+'/operations',{'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow','reuseExisting':True},(400,))
            reconciled=call(root+'/operations/'+crash['id']+'/recover',{'action':'inspect','note':'Inspect receipt and retained evidence after owned fixture crash.'})
            assert reconciled['recovery']['process']['state']=='gone',reconciled
            closed=call(root+'/operations/'+crash['id']+'/recover',{'action':'close_unknown','note':'Recorded fixture process is gone. Retain unknown completion, clear approval and never redispatch this identity.'})
            assert closed['status']=='interrupted' and closed['recovery']['outcome']=='unknown'
            again=call(root+'/operations/'+crash['id']+'/execute',{});assert again['replayed'] and again['status']=='interrupted'
            for args in [{'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow'}, {'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow','reuseExisting':True}]:call(root+'/operations',args,(400,))
            retry=propose({'tool':'lab_curl','port':fixture.http.server_port,'path':'/slow','retryOf':crash['id']})
            assert retry['id']!=crash['id'] and retry['status']=='proposed'
            call(root+'/operations/'+retry['id']+'/execute',{},(400,))
            approve(retry);execute(retry)
            # Scope and parameter rejection never sends target traffic.
            for args in [{'tool':'lab_curl','port':22},{'tool':'lab_curl','port':fixture.http.server_port,'path':'/not-approved'},{'tool':'shell','command':'id'}]:call(root+'/operations',args,(400,))
            print('Recovery reconciled; generating reviewed report and exports',flush=True)
            analysis=state()['analysis'];assert analysis['dns'] and analysis['tls'] and analysis['technologies']
            false_positive=next(f for f in analysis['findings'] if f['observation']['kind']=='header_not_observed')
            call(root+'/findings/review',{'findingId':false_positive['id'],'disposition':'false_positive','severity':'info','confidence':'high','note':'Expected omission on this benign fixture; do not present this informational hypothesis as a vulnerability.'})
            reviewed=state()['analysis'];assert next(f for f in reviewed['findings'] if f['id']==false_positive['id'])['disposition']=='false_positive'
            report=call(root+'/report',{},(201,200));report_id=report['id']
            for fmt,extension in [('json','json'),('markdown','md'),('html','html')]:
                code,_,raw=request(client,'/api/v1/hex/workspace/reports/'+report_id+'/export/'+fmt);assert code==200
                (DEST/('report.'+extension)).write_bytes(raw)
            assert false_positive['observation']['correlationId'] not in json.loads((DEST/'report.json').read_text())['reproductionSummary']
            call(root+'/scope/revoke',{'scopeId':scope_id});assert not state()['connection']['connected']
            full=[call(root+'/operations/'+item['id']) for item in results]
            summary={'harnessExecutionId':os.environ.get('HEXB_HARNESS_EXECUTION_ID'),'environment':'owned-loopback-controlled-DNS-HTTP-TLS-passive-not-remote','runId':rid,'scopeId':scope_id,'ports':scope['ports'],'planningCancelled':True,'initialPlan':first,'adaptivePlan':adaptive,'operations':full,'cancelledOperation':cancelled_result,'interruptedOperationId':crash['id'],'crashRecovery':'closed interrupted with unknown outcome; old identity never redispatched','reconciliation':reconciled,'closedRecovery':closed,'explicitRetryOperationId':retry['id'],'analysis':reviewed,'falsePositiveFindingId':false_positive['id'],'reportId':report_id,'exports':3,'scopeRevoked':True,'passiveProxyRequests':fixture.passive.count,'passiveProxyPaths':fixture.passive.paths,'dnsQueries':len(fixture.dns.queries)}
            (DEST/'pipeline.json').write_text(json.dumps(summary,indent=2)+'\n')
            print(json.dumps({'runId':rid,'reportId':report_id,'tools':[op['tool'] for op in full],'evidenceIds':[op['result']['evidenceId'] for op in full],'findings':len(reviewed['findings']),'falsePositiveFindingId':false_positive['id'],'exports':3,'activeCancellation':True,'activeCrashRecovery':True,'scopeRevoked':True}))
        finally:
            cleanup=cleanup_fixture(client,root,scope_id,fixture,DEST)
            if not cleanup['scopeRevocationAcknowledged'] or not cleanup['fixtureClosed']:
                raise RuntimeError('Fixture cleanup incomplete; inspect cleanup.json before any retry')

if __name__=='__main__':
    def stop(signum,frame):
        print('Acceptance interrupted by signal '+str(signum)+'; revoking fixture scope',flush=True)
        raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,stop)
    main()
