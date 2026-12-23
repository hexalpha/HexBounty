#!/usr/bin/env python3
"""Reconcile the explicitly identified legacy test claim. Never dispatch/retry."""
import json
from pathlib import Path
from accept_phase58 import request,session,BASE


def main():
    dest=Path(__file__).resolve().parents[3]/'docs/phase62-evidence'
    old=json.loads((dest.parent/'phase61-evidence/pipeline.json').read_text())
    rid=old['runId'];oid=old['interruptedOperationId'];root='/api/v1/hex/workspace/runs/'+rid+'/lab/operations/'+oid
    client=session();assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    def call(path,data=None):
        code,_,raw=request(client,path,data);assert code==200,(code,raw[:200]);return json.loads(raw)['data']
    before=call(root)
    inspect=call(root+'/recover',{'action':'inspect','note':'Reconcile deliberately interrupted Phase 6.1 owned fixture execution; do not retry.'})
    assert inspect['recovery']['process']['state']!='alive'
    close=call(root+'/recover',{'action':'close_unknown','note':'Phase 6.1 fixtures are shut down and scope is revoked. Legacy process receipt is absent; completion stays unknown. Close review without retrying or asserting success.'})
    after=call(root)
    assert after['status']=='interrupted' and before['result']==after['result']
    assert close['recovery']['approvalExpired'] and close['recovery']['outcome']=='unknown'
    result={'runId':rid,'operationId':oid,'beforeStatus':before['status'],'reconciliation':inspect,'closure':close,'retainedResultUnchanged':True,'noDispatchRequested':True}
    (dest/'historical-recovery.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'operationId':oid,'status':after['status'],'outcome':'unknown','retainedResultUnchanged':True}))

if __name__=='__main__':main()
