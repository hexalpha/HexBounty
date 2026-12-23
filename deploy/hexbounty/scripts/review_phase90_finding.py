#!/usr/bin/env python3
"""Analyst review of a contextual header indicator; no target traffic or redispatch."""
import json,hashlib
from pathlib import Path
from accept_phase58 import session,request,BASE
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 record=json.loads((DEST/'pipeline.json').read_text())['assessments'][0];rid=record['runId'];c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data);assert code in [200,201],(path,code);return json.loads(raw)['data']
 before=call('/runs/'+rid+'/lab');finding=next(f for f in before['web']['findings']if f['category']=='misconfiguration'and f['verificationStatus']=='POTENTIAL');review={'findingId':finding['id'],'note':'Analyst reviewed the cited owned ephemeral fixture response. Header absence is an actual observation, but this fixture has no sensitive user data or security requirement establishing exploitability. Reject the vulnerability hypothesis; retain the original HTTP evidence.','positiveEvidenceIds':finding['evidence'][:1],'negativeEvidenceIds':[]}
 call('/runs/'+rid+'/web/findings/review',{**review,'status':'UNDER_REVIEW'});call('/runs/'+rid+'/web/findings/review',{**review,'status':'FALSE_POSITIVE'});after=call('/runs/'+rid+'/lab');assert next(f for f in after['web']['findings']if f['id']==finding['id'])['verificationStatus']=='FALSE_POSITIVE';assert len(before['operations'])==len(after['operations'])
 report=call('/runs/'+rid+'/lab/report/draft',{});result={'runId':rid,'findingId':finding['id'],'states':['POTENTIAL','UNDER_REVIEW','FALSE_POSITIVE'],'reviewer':'explicit local acceptance analyst; not model','reason':review['note'],'originalReportIdPreserved':record['reportId'],'reportId':report['id'],'newExecutions':0,'exports':{}}
 for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
  code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(DEST/rid/('reviewed-report.'+ext)).write_bytes(raw);result['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
 (DEST/'finding-review.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
