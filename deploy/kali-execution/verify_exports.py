"""Export actual completed reports over verified HTTPS; retain byte hashes."""
import hashlib,json
from pathlib import Path
from live_client import call,raw,save,ROOT
D=ROOT/'docs/kali-execution';r=json.loads((D/'runtime-acceptance.json').read_text());ids=[r['broker']['reportId'],r['worker']['reportId'],r['nativeProtectedInput']['metadataReportId']];browser=D/'browser-acceptance.json'
if browser.exists():
 b=json.loads(browser.read_text())
 if b.get('capability'):ids.append(b['capability']['reportId'])
baseline=json.loads((Path.home()/'.local/share/hexbounty/kali-execution/baseline.json').read_text());old={x['id']for x in baseline['hex_workspace_reports']}
for item in call('/reports')['reports']:
 if item['id']not in old and item['id']not in ids:ids.append(item['id'])
exports=[]
for rid in ids:
 for fmt,ext in [('pdf','pdf'),('json','json'),('markdown','md'),('html','html')]:
  code,body=raw('/api/v1/hex/workspace/reports/'+rid+'/export/'+fmt);assert code==200,(rid,fmt,code)
  target=D/(rid+'.'+ext);target.write_bytes(body);exports.append({'reportId':rid,'format':fmt,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest(),'path':str(target.relative_to(ROOT))})
  if fmt=='pdf':assert body.startswith(b'%PDF-')
  if fmt=='json':json.loads(body)
  if fmt=='html':assert b'<html'in body.lower()
save('report-exports.json',exports);print(json.dumps({'reports':len(ids),'exports':len(exports),'allHttp200':True}))
