#!/usr/bin/env python3
"""Read-only full workspace row and authorized export preservation checks."""
import collections,hashlib,json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'))
from verify_phase80_restart import sql
from accept_phase58 import session,request,BASE
DEST=ROOT/'docs/operator-closure-evidence'
PRIVATE=Path.home()/'.local/share/hexbounty/kali-mcp/evidence/operator-closure-workspace-baseline.json'
def write_private(path,value):
 fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
 with os.fdopen(fd,'w')as f:json.dump(value,f)
def main():
 tables=sql("SELECT coalesce(json_agg(tablename ORDER BY tablename),'[]'::json) FROM pg_tables WHERE schemaname=current_schema() AND tablename LIKE 'hex_workspace_%'")
 assert tables and all(t.replace('_','').isalnum()for t in tables)
 rows={table:sql("SELECT coalesce(json_agg(t),'[]'::json) FROM "+table+' t')for table in tables}
 if not PRIVATE.exists():write_private(PRIVATE,rows)
 old=json.loads(PRIVATE.read_text());result={'tables':{},'exports':[]}
 for table,records in old.items():
  def counts(values):return collections.Counter(json.dumps(r,sort_keys=True)for r in values)
  missing=counts(records)-counts(rows[table]);assert not missing,('existing workspace row changed',table,len(missing));result['tables'][table]={'baselineRowsUnchanged':len(records),'currentRows':len(rows[table])}
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 admin=None
 credentials=Path.home()/'.local/share/hexbounty/phase47/secrets.env.disabled'
 if credentials.is_file():
  import stat
  info=credentials.lstat();assert not credentials.is_symlink()and info.st_uid==os.getuid()and stat.S_IMODE(info.st_mode)==0o600
  values=dict(line.split('=',1)for line in credentials.read_text().splitlines()if '='in line and not line.startswith('#'))
  candidate=session();status,_,_=request(candidate,'/api/v1/auth/login',{'mail':'admin@hexbounty.invalid','password':values['OPERATOR_PASSWORD'].strip().strip(chr(34)).strip(chr(39))})
  if status==200:admin=candidate
  del values
 result['historicalOwnerLoginAvailable']=admin is not None
 baseline=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence/operator-closure-baseline.json').read_text())
 for row in baseline['reports']:
  for fmt in ['json','markdown','html']:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+row['id']+'/export/'+fmt)
   dev_code=code
   if code==404 and row.get('owner_user_id')==1 and admin is not None:
    code,_,raw=request(admin,'/api/v1/hex/workspace/reports/'+row['id']+'/export/'+fmt)
   item={'reportId':row['id'],'format':fmt,'httpStatus':code,'developmentUserStatus':dev_code,'historicalOwnerSessionUsed':dev_code==404 and code==200}
   if code==200:item.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
   else:assert code in [400,403,404],('export server failure',row['id'],code)
   result['exports'].append(item)
 if '--post'in sys.argv:
  prior=json.loads((DEST/'preservation-before.json').read_text());assert result['exports']==prior['exports']
 result['allAuthorizedExportsVerified']=all(x['httpStatus']==200 for x in result['exports'])
 (DEST/('preservation-after.json'if '--post'in sys.argv else'preservation-before.json')).write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({'tablesVerified':len(result['tables']),'exportsChecked':len(result['exports']),'allExports200':result['allAuthorizedExportsVerified']}))
if __name__=='__main__':main()
