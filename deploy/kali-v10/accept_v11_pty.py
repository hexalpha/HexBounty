#!/usr/bin/env python3
"""Explicit operator-owned local PTY acceptance; harmless identity and marker only."""
import hashlib,json,os,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'))
from accept_phase58 import session,request,BASE
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(ROOT/'docs/phase110-evidence')));run=json.loads(Path(os.environ.get('HEXB_ACCEPTANCE_PIPELINE',str(DEST/'pipeline.json'))).read_text())['runId'];c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
path='/api/v1/hex/workspace/runs/'+run+'/operator-terminal'
def call(data,codes=(200,)):
 code,_,raw=request(c,path,data);assert code in codes,(code,raw[:120]);return json.loads(raw)['data']
s=call({'action':'create','consent':True,'timeoutSeconds':30,'cols':90,'rows':25});base={'sessionId':s['id']};receipt={};result={'runId':run,'sessionId':s['id']}
try:
 call({**base,'action':'resize','cols':96,'rows':26});data="id; printf 'V11_PTY_OK\\n'\n";args={**base,'action':'input','data':data,'nonce':'v11-marker'};call(args);assert call(args)['duplicateSuppressed'];call({**base,'action':'input','data':'exit 0\n','nonce':'v11-exit'});deadline=time.monotonic()+10
 while True:
  receipt=call({**base,'action':'read'})
  if receipt['session']['status']!='running':break
  assert time.monotonic()<deadline;time.sleep(.1)
 assert receipt['session']['exitCode']==0 and 'V11_PTY_OK'in receipt['output'];result['receipt']=receipt;report=call({**base,'action':'report'},(200,201));result['reportId']=report['id'];result['exports']={}
 for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
  code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(DEST/('pty-report.'+ext)).write_bytes(raw);result['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
 print(json.dumps({'reportId':report['id'],'sessionId':s['id'],'sha256':receipt['sha256']}))
finally:
 if receipt.get('session',{}).get('status')=='running'or not receipt:call({**base,'action':'cancel'})
 (DEST/'pty.json').write_text(json.dumps(result,indent=2)+'\n')
