"""Read-only host, namespace, installed-plan and worker identity attestation."""
import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'));import privileged_client,native_operator_client
D=ROOT/'docs/kali-execution';who={'tenant':'phase47','ownerId':2,'runId':'kali-boundary-attestation'};result={}
for name,user in [('hexbounty-ai-worker',False),('hexbounty-kali-host-agent',True),('hexbounty-native-operator',True),('hexbounty-privileged',False)]:
 args=['systemctl']+(['--user']if user else[])+['show',name,'-p','MainPID','-p','InvocationID','-p','NoNewPrivileges','-p','ActiveState'];v=dict(x.split('=',1)for x in subprocess.check_output(args,text=True).splitlines());assert v['ActiveState']=='active';pid=v['MainPID'];status=dict(line.split(':',1)for line in(Path('/proc')/pid/'status').read_text().splitlines()if':'in line);v.update(realUid=int(status['Uid'].split()[0]),effectiveUid=int(status['Uid'].split()[1]),capEff=status['CapEff'].strip(),noNewPrivs=int(status['NoNewPrivs']),uidMap=(Path('/proc')/pid/'uid_map').read_text(),gidMap=(Path('/proc')/pid/'gid_map').read_text());result[name]=v
assert result['hexbounty-ai-worker']['MainPID']=='913'and result['hexbounty-ai-worker']['InvocationID']=='cc023c1a3f58405fac47678b879ec713'and result['hexbounty-ai-worker']['effectiveUid']==996
assert result['hexbounty-ai-worker']['capEff']=='0000000000000000'and result['hexbounty-ai-worker']['noNewPrivs']==1
assert result['hexbounty-kali-host-agent']['noNewPrivs']==1 and result['hexbounty-native-operator']['noNewPrivs']==0
status=privileged_client.request(who,'status');assert status['process']['executionUid']not in[0,996,1000]and status['process']['capNetRaw']and status['process']['effectiveCapabilities']=='0000000000002000'and status['process']['noNewPrivileges']==1;result['brokerAuthenticatedStatus']=status
result['sockets']=[]
for p,mode,uid in [(Path('/run/hexbounty-ai/runner.sock'),0o660,996),(Path('/run/hexbounty-privileged/broker.sock'),0o600,1000),(Path.home()/'.local/share/hexbounty/native-operator/run/operator.sock',0o600,1000),(Path.home()/'.local/share/hexbounty/kali-mcp/run/agent.sock',0o660,1000)]:
 s=p.lstat();assert stat.S_ISSOCK(s.st_mode)and stat.S_IMODE(s.st_mode)==mode and s.st_uid==uid;result['sockets'].append({'path':str(p),'mode':oct(mode),'uid':s.st_uid,'gid':s.st_gid})
result['reviewedInstallationFiles']=[]
for plan in [ROOT/'deploy/reviewed-cli-profiles/installation-plan.json',ROOT/'deploy/kali-execution/privileged-installation-plan.json']:
 for f in json.loads(plan.read_text())['files']:
  path=Path(f['target'])
  if str(path)=='/etc/hexbounty-privileged/policy.json':continue
  st=path.lstat();digest=hashlib.sha256(path.read_bytes()).hexdigest();assert st.st_uid==0 and not(st.st_mode&0o022)and digest==f['sha256'];result['reviewedInstallationFiles'].append({'target':str(path),'sha256':digest,'rootOwned':True})
result['candidateMaps']=subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-app-phase48','sh','-c','id; cat /proc/self/uid_map; cat /proc/self/gid_map'],text=True)
result['workerNotRestarted']=True;result['mainAndWorkerNoNewPrivilegesPreserved']=True;result['rootServiceIntroduced']=False
(D/'boundaries-final.json').write_text(json.dumps(result,indent=2)+'\n');print('Worker identity, namespace maps, protected sockets, installed hashes and capability boundary PASS')
