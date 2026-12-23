#!/usr/bin/env python3
"""Regenerate only the retained native report; never redispatch a tool."""
import hashlib,json,time
from pathlib import Path
from accept_phase58 import session,request,BASE
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 record=json.loads((DEST/'native-juice.json').read_text());c=session();deadline=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data);assert code in [200,201],(code,raw[:200]);return json.loads(raw)['data']
 root='/runs/'+record['runId']+'/lab';before=call(root);ids=[o['id']for o in before['operations']];assert all(o['status']=='complete'for o in before['operations']);assert any(o['verified']for o in before['web']['completion']);report=call(root+'/report/draft',{});after=call(root);assert [o['id']for o in after['operations']]==ids
 record.update(reportId=report['id'],web=after['web'],plans=after['plans'],operations=[call(root+'/operations/'+oid)for oid in ids],verifiedCompletion=True,reportRecoveredWithoutRedispatch=True,exports={});folder=DEST/record['runId'];folder.mkdir(exist_ok=True)
 for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
  code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(folder/('report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
 for a in after['web']['artifacts']:
  code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+record['runId']+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];(folder/(a['id']+'.png')).write_bytes(raw)
 code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+record['runId']+'/web/har');assert code==200;(folder/'sanitized.har').write_bytes(raw);record['harExportSha256']=hashlib.sha256(raw).hexdigest();(DEST/'native-juice.json').write_text(json.dumps(record,indent=2)+'\n');print(json.dumps({'nativeJuiceShop':'PASS','verifiedCompletion':True,'runId':record['runId'],'reportId':report['id'],'exports':3,'redispatches':0}))
if __name__=='__main__':main()
