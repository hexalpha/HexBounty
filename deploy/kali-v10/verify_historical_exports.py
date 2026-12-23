#!/usr/bin/env python3
"""Read-only V9 report and browser evidence integrity check; no tool dispatch."""
import hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'))
from accept_phase58 import session,request,BASE
def main():
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 dest=ROOT/'docs/phase90-evidence';out={'reportExports':0,'pngs':0,'hars':0,'operations':0}
 for r in json.loads((dest/'reports.json').read_text()):
  for fmt,info in r['exports'].items():
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+r['reportId']+'/export/'+fmt);assert code==200 and hashlib.sha256(raw).hexdigest()==info['sha256'];out['reportExports']+=1
 records=[]
 for name in ['pipeline.json','native-juice.json','native-vendors.json','native-dvwa-high-observed.json','recovery.json']:
  d=json.loads((dest/name).read_text());records+=d.get('assessments',[d])
 for r in records:
  prefix='/api/v1/hex/workspace/runs/'+r['runId'];code,_,raw=request(c,prefix+'/lab');assert code==200;state=json.loads(raw)['data']
  for item in state.get('web',{}).get('artifacts',[]):
   if item.get('contentType')!='image/png':continue
   code,_,raw=request(c,prefix+'/web/artifacts/'+item['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==item['sha256'];out['pngs']+=1
  if r.get('harExportSha256'):
   code,_,raw=request(c,prefix+'/web/har');assert code==200 and hashlib.sha256(raw).hexdigest()==r['harExportSha256'];out['hars']+=1
  for op in r['operations']:
   code,_,raw=request(c,prefix+'/lab/operations/'+op['id']);assert code==200;live=json.loads(raw)['data'];assert live['result']['evidenceChecksum']==op['result']['evidenceChecksum']and live['evidenceIntegrityValid'];out['operations']+=1
 (ROOT/'docs/phase100-evidence/recovery-tests/historical-integrity.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out))
if __name__=='__main__':main()
