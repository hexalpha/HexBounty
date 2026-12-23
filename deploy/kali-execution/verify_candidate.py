"""Final rootless candidate, persisted receipts and build attestation. No restart."""
import collections,hashlib,json,subprocess,sys
from pathlib import Path
from live_client import call,raw,save,ROOT
sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'));from application_bridges import Bridges
D=ROOT/'docs/kali-execution';r=json.loads((D/'runtime-acceptance.json').read_text());result={};inspected=json.loads(subprocess.check_output(['docker','--context','rootless','inspect','hexbounty-phase47-app-phase48','hexbounty-phase47-db','hexbounty-phase47-docker-api-proxy','hexbounty-phase47-access-proxy'],text=True));result['candidate']=[{'name':v['Name'],'image':v['Image'],'configuredImage':v['Config']['Image'],'status':v['State']['Status'],'health':v['State'].get('Health',{}).get('Status'),'privileged':v['HostConfig']['Privileged']}for v in inspected];assert all(v['status']=='running'and not v['privileged']for v in result['candidate']);assert all(v['health']=='healthy'for v in result['candidate'][:3])
assert raw('/api/v1/info')[0]==200;result['strictCAHTTPS']=True
built=Path.home()/'.local/share/hexbounty/kali-execution/build/hexbounty';sha=hashlib.sha256(built.read_bytes()).hexdigest();deployed=subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-app-phase48','sha256sum','/opt/hexbounty/bin/hexbounty'],text=True).split()[0];assert sha==deployed;result['testedBinarySha256']=sha;result['binaryMatchesTestedBuild']=True
assert'statically linked'in subprocess.check_output(['file',str(built)],text=True)
for kind in ['broker','worker']:
 item=r[kind];state=call('/runs/'+item['runId']+'/lab');operation=next(o for o in state['operations']if o['id']==item['operation']['id']);assert operation['evidenceIntegrityValid']and operation['result']['evidenceChecksum']==item['operation']['result']['evidenceChecksum'];assert call('/reports/'+item['reportId'])['id']==item['reportId']
result['completedEvidencePreservedAfterAppRestart']=True
worker=subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID'],text=True);assert'MainPID=913'in worker and'cc023c1a3f58405fac47678b879ec713'in worker;result['workerUnchanged']=True
ids=[r[k]['operation']['id']for k in ['broker','worker']];browser=D/'browser-acceptance.json'
if browser.exists():
 b=json.loads(browser.read_text())
 if b.get('capability'):ids.append(b['capability']['operationId'])
starts=collections.Counter()
for line in(Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines():
 e=json.loads(line)
 if e.get('action')=='lab.started':starts[e.get('operationId')]+=1
assert all(starts[oid]==1 for oid in ids);result['dispatchCounts']={oid:starts[oid]for oid in ids};result['duplicateDispatches']=0
result['currentApplications']=Bridges().status();jar=Path.home()/'.local/share/hexbounty/phase100-build/hexbounty-burp-bridge.jar';result['preservedBurpJarSha256']=hashlib.sha256(jar.read_bytes()).hexdigest();result['newBurpJVMStarted']=False
result['sourceHashes']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()for directory in ['deploy/kali-execution','integrations/hexbounty-kali-host-agent','integrations/hexbounty-privileged-broker']for p in(ROOT/directory).glob('*.py')}
result['sourceHashes'].update({str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()for p in [ROOT/'backend/pkg/server/services/hexbounty_terminal.go',ROOT/'backend/pkg/tools/kali_lab.go',ROOT/'backend/pkg/tools/kali_operator.go',ROOT/'frontend/src/pages/hexbounty/native-terminal.tsx',ROOT/'frontend/src/pages/hexbounty/privileged-capability.tsx',ROOT/'frontend/src/pages/product/work-session.tsx',ROOT/'frontend/src/styles/index.css']})
save('candidate-final.json',result);print(json.dumps({'candidate':'healthy rootless development','strictTLS':'PASS','testedBinaryMatches':True,'workerUnchanged':True,'duplicateDispatches':0}))
