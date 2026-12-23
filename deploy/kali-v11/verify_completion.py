#!/usr/bin/env python3
"""Bounded preservation/export checks and explicit host-outage evidence test."""
import hashlib,json,os,sqlite3,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'deploy/hexbounty/scripts'),str(ROOT/'deploy/kali-v10')]
from accept_phase58 import session,request,BASE
from verify_phase80_restart import sql
from host_rpc import rpc
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(ROOT/'docs/master-completion-evidence')))
def main():
 end=time.monotonic()+60
 while True:
  d=json.loads(subprocess.check_output(['docker','--context','rootless','inspect','hexbounty-phase47-app-phase48']))[0]
  if d['State'].get('Health',{}).get('Status')=='healthy':break
  assert time.monotonic()<end;time.sleep(1)
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 workflow=json.loads((DEST/'owned-workflow.json').read_text());pty=json.loads((DEST/'pty.json').read_text());rid=workflow['runId']
 paths=['/runs/'+rid+'/lab/operations/application-'+workflow['applicationReceipt']['sha256'],'/runs/'+rid+'/lab/operations/terminal-'+pty['sessionId']]
 def call(path):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path);assert code==200,(path,code);return json.loads(raw)['data']
 if '--offline'in sys.argv:
  db=sqlite3.connect('file:'+str(Path.home()/'.config/hexbounty/kali-host-agent/labs/registry.sqlite')+'?mode=ro',uri=True);assert db.execute("SELECT count(*) FROM operations WHERE status='running'").fetchone()[0]==0;db.close()
  terminal=sqlite3.connect('file:'+str(Path.home()/'.config/hexbounty/kali-host-agent/labs/terminals/terminal.sqlite')+'?mode=ro',uri=True);assert all(json.loads(row[0]).get('status')!='running' for row in terminal.execute('SELECT body FROM sessions'));terminal.close()
  subprocess.run(['systemctl','--user','stop','hexbounty-kali-host-agent'],check=True)
  try:
   result={path:call(path)['evidenceIntegrityValid']for path in paths};assert all(result.values());(DEST/'offline-evidence.json').write_text(json.dumps(result,indent=2)+'\n')
  finally:subprocess.run(['systemctl','--user','start','hexbounty-kali-host-agent'],check=True)
  return
 result={'database':{}};rows={k:sql("SELECT coalesce(json_agg(t ORDER BY id),'[]'::json) FROM "+t+' t')for k,t in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]}
 defaults=['v10-recovery-baseline.json','master-completion-baseline.json','master-completion-pre-restart.json']+(['unified-completion-baseline.json','unified-completion-pre-restart.json']if DEST.name=='unified-completion-evidence'else[])
 names=os.environ.get('HEXB_ACCEPTANCE_BASELINES',','.join(defaults)).split(',')
 if any(Path(name).name!=name or not name.endswith('.json')for name in names):raise ValueError('baseline names must be JSON basenames')
 for name in names:
  old=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence'/name).read_text());counts={}
  for key in rows:
   index={r['id']:r for r in rows[key]};assert all(index.get(r['id'])==r for r in old[key]),(name,key);counts[key]=len(old[key])
  result['database'][name]=counts
 result['database']['current']={k:len(v)for k,v in rows.items()};result['exports']=[]
 for row in rows['reports']:
  if row['run_id']!=rid:continue
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+row['id']+'/export/'+fmt);assert code==200;result['exports'].append({'id':row['id'],'format':fmt,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)})
 (DEST/('exports-'+('after'if '--post'in sys.argv else'before')+'.json')).write_text(json.dumps(result['exports'],indent=2)+'\n')
 if '--post'in sys.argv:assert result['exports']==json.loads((DEST/'exports-before.json').read_text())
 for path in paths:assert call(path)['evidenceIntegrityValid']
 for op in workflow['operations']:
  live=call('/runs/'+rid+'/lab/operations/'+op['id']);assert live['evidenceIntegrityValid']and live['result']['evidenceChecksum']==op['result']['evidenceChecksum']
 audit=[json.loads(l)for l in(Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()];result['dispatchCounts']={op['id']:sum(e.get('action')=='lab.started'and e.get('operationId')==op['id']for e in audit)for op in workflow['operations']};assert all(v==1 for v in result['dispatchCounts'].values())
 for item in workflow['web']['artifacts']:
  code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/artifacts/'+item['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==item['sha256']
 code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/har');assert code==200 and hashlib.sha256(raw).hexdigest()==workflow['harSha256']
 result['mcp']=rpc('host_status',{})[1];assert not result['mcp']['isRoot'];assert rpc('host_status',{},token_override='invalid-completion-token')[0]==403
 result['inventory']={k:v for k,v in rpc('capabilities_discover',{'limit':1})[1].items()if k!='tools'}
 before=json.loads((DEST/'deployment-before.json').read_text());after={'id':d['Id'],'image':d['Image'],'user':d['Config']['User'],'security':{k:d['HostConfig'].get(k)for k in ['Privileged','CapAdd','CapDrop','SecurityOpt','ReadonlyRootfs','Memory','NanoCpus','PidsLimit','UsernsMode']},'mounts':[{'destination':m['Destination'],'rw':m['RW']}for m in d['Mounts']]};assert all(before[k]==after[k]for k in ['user','security','mounts']);result['deployment']={**after,'health':'healthy','boundariesUnchanged':True}
 (DEST/('post-restart.json'if '--post'in sys.argv else'pre-restart.json')).write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'database':result['database'],'exports':len(result['exports']),'health':'healthy'}))
if __name__=='__main__':main()
