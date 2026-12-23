#!/usr/bin/env python3
"""Candidate-only benign acceptance. Credentials stay in memory; no external scans."""
import http.cookiejar
import json
from pathlib import Path
import time
import urllib.error
import urllib.request

BASE = 'http://127.0.0.1:8548'
PRIVATE = Path.home()/'.local/share/hexbounty/kali-mcp'

def session():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

def request(op, path, data=None, headers=None, method=None, timeout=60):
    req=urllib.request.Request(BASE+path,data=None if data is None else json.dumps(data).encode(),headers={'Content-Type':'application/json',**(headers or {})},method=method)
    try:
        with op.open(req,timeout=timeout) as r:return r.status,r.headers.get('Content-Type'),r.read()
    except urllib.error.HTTPError as e:return e.code,e.headers.get('Content-Type'),e.read()

def main():
    op=session()
    assert request(op,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    body={'program':'Phase 5.8 local benign host acceptance','target':'localhost','allowedAssets':['localhost'],'excludedAssets':[], 'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'FULLY_AUTOMATIC','notes':'Explicitly authorized local id/whoami/uname/version checks only. No scans, installations or privilege escalation.'}
    status,_,raw=request(op,'/api/v1/hex/workspace/runs',body,{'Idempotency-Key':'phase58-local-host-acceptance-v3'})
    assert status in (200,201),(status,raw[:300])
    run=json.loads(raw)['data'];rid=run['id'];print('acceptance run',rid,flush=True)
    root='/api/v1/hex/workspace/runs/'+rid
    status,_,raw=request(op,root+'/agents')
    current=json.loads(raw).get('data',{}) if status==200 else {}
    if not current or not current.get('id'):
        status,_,raw=request(op,root+'/agents',{'objective':'Determine the Kali host user identity using kali_id. Use a concise reason and question.','allowedTools':['kali_id'],'maxDecisions':1,'maxExecutions':1,'maxRetries':1,'tokenBudget':96,'maxTotalTokens':4096,'inferenceTimeoutSeconds':120})
        assert status in (200,201,202),(status,raw[:300])
    deadline=time.monotonic()+145
    while time.monotonic()<deadline:
        status,_,raw=request(op,root+'/agents');assert status==200
        agent=json.loads(raw)['data']
        if agent['state'] in ['COMPLETED','FAILED','CANCELLED']:break
        time.sleep(.5)
    else:raise AssertionError('controller did not terminate within acceptance deadline')
    print('controller',agent['state'],'executions',agent['executionCount'],'tokens',agent['totalTokens'],flush=True)
    assert agent['state']=='COMPLETED',agent.get('error')
    assert agent['executionCount']==1
    status,_,raw=request(op,root+'/workflows');assert status==200
    tasks=json.loads(raw)['data']['tasks'];assert len(tasks) in (1,6)
    first=next(t for t in tasks if t['tool']=='kali_id');assert first['tool']=='kali_id' and first['status']=='complete' and first['exitCode']==0 and 'uid=' in first['stdout'],first
    assert any(e['data'].get('executionLocation')=='kali-host' for e in first['evidence'])
    # Additional fixed adapters use the same scoped, durable workflow API, no model shell.
    if len(tasks)==1:
        status,_,raw=request(op,root+'/workflows',{'tasks':[{'ref':'step'+str(i),'tool':name,'target':'localhost','depends_on':(['step'+str(i-1)] if i else [])} for i,name in enumerate(['kali_whoami','kali_uname','kali_id_version','kali_whoami_version','kali_uname_version'])]})
        assert status==202,(status,raw[:300])
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        status,_,raw=request(op,root+'/workflows');tasks=json.loads(raw)['data']['tasks']
        if len(tasks)==6 and all(t['status']=='complete' for t in tasks):break
        time.sleep(.25)
    assert len(tasks)==6 and all(t['status']=='complete' and t['exitCode']==0 and t['stdout'] and t['evidence'] for t in tasks),[(t['tool'],t['status'],t.get('error')) for t in tasks]
    status,_,raw=request(op,'/api/v1/hex/workspace/reports');reports=json.loads(raw)['data']['reports'];report=next(x for x in reports if x['runId']==rid)
    evidence = [f"workflow:{t['id']} ({t['tool']}, kali-host, exit {t['exitCode']}): " + t['stdout'].strip() for t in tasks]
    summary=report['reproductionSummary'].split('\n\nVerified local host workflow results:',1)[0]+'\n\nVerified local host workflow results: '+', '.join(t['tool'] for t in tasks)+'. All six commands completed with exit 0; raw output and structured evidence are persisted on each workflow task.'
    if report['evidence'] != evidence or report['reproductionSummary'] != summary:
        status,_,raw=request(op,'/api/v1/hex/workspace/reports/'+report['id'],{'evidence':evidence,'reproductionSummary':summary},method='PATCH')
        assert status==200,(status,raw[:300])
    for fmt in ['json','markdown','html']:assert request(op,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt)[0]==200
    result={'runId':rid,'agentState':agent['state'],'executions':agent['executionCount'],'tokens':agent['totalTokens'],'tasks':[{'id':t['id'],'tool':t['tool'],'status':t['status'],'exitCode':t['exitCode'],'evidenceCount':len(t['evidence'])} for t in tasks],'reportId':report['id'],'reportExports':3}
    out=PRIVATE/'phase58-live.json';out.write_text(json.dumps(result,indent=2)+'\n');out.chmod(0o600)
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
