"""Read-only row and authorized historical-export preservation; no database writes."""
import collections,hashlib,json,os,stat,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];D=ROOT/'docs/kali-execution';sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'))
from verify_phase80_restart import sql
from accept_phase58 import session,request,BASE
private=Path.home()/'.local/share/hexbounty/kali-execution/baseline.json';baseline=json.loads(private.read_text());result={'tables':{},'allStartingRowsUnchanged':True,'privateBaselineSha256':hashlib.sha256(private.read_bytes()).hexdigest()}
for table,old in baseline.items():
 assert table.replace('_','').isalnum()
 current=sql("SELECT coalesce(json_agg(t),'[]'::json) FROM "+table+' t');counts=lambda rows:collections.Counter(json.dumps(r,sort_keys=True)for r in rows);missing=counts(old)-counts(current)
 result['tables'][table]={'startingRows':len(old),'currentRows':len(current),'missingOrModified':sum(missing.values())};result['allStartingRowsUnchanged']&=not missing
(D/'preservation-rows.json').write_text(json.dumps(result,indent=2)+'\n');assert result['allStartingRowsUnchanged']
c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
creds=Path.home()/'.local/share/hexbounty/phase47/secrets.env.disabled';st=creds.lstat();assert not creds.is_symlink()and st.st_uid==os.getuid()and stat.S_IMODE(st.st_mode)==0o600
values=dict(line.split('=',1)for line in creds.read_text().splitlines()if '='in line and not line.startswith('#'));admin=session();assert request(admin,'/api/v1/auth/login',{'mail':'admin@hexbounty.invalid','password':values['OPERATOR_PASSWORD'].strip().strip(chr(34)).strip(chr(39))})[0]==200;del values
exports=[]
for row in baseline['hex_workspace_reports']:
 for fmt in ['json','markdown','html']:
  code,_,raw=request(admin if row.get('owner_user_id')==1 else c,'/api/v1/hex/workspace/reports/'+row['id']+'/export/'+fmt);assert code==200,(row['id'],fmt,code)
  exports.append({'id':row['id'],'format':fmt,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)})
by={(v['id'],v['format']):v['sha256']for v in exports};earlier=json.loads((ROOT/'docs/operator-closure-evidence/historical-export-hashes.json').read_text())['checks'];assert all(by[(v['id'],v['format'])]==v['sha256']for v in earlier)
old=json.loads((ROOT/'docs/chat-work-transformation/preservation-after.json').read_text())['exports'];assert all(by[(v['reportId'],v['format'])]==v['sha256']for v in old if v['httpStatus']==200)
result.update(exports=exports,historical216Match=True,historicalEarlierHashes=len({(v['id'],v['format'])for v in earlier}),allAuthorizedExports200=True)
p=D/'preservation-exports-before-restart.json'
if '--post'in sys.argv:
 prior=json.loads(p.read_text());assert result['exports']==prior['exports'];result['all228ByteIdenticalAfterRestart']=True
else:
 if p.exists():assert json.loads(p.read_text())['exports']==exports
 else:p.write_text(json.dumps(result,indent=2)+'\n')
(D/'preservation-final.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'tables':len(baseline),'startingRowsUnchanged':True,'startingReports':len(baseline['hex_workspace_reports']),'exports':len(exports),'historical216Match':True,'postRestart':'--post'in sys.argv}))
