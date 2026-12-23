#!/usr/bin/env python3
"""Native local-only read interfaces; no exploit, active scanner or external target."""
import json,os,secrets,signal,socket,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from application_bridges import Bridges
PRIVATE=Path.home()/'.local/share/hexbounty/phase100-apps';PRIVATE.mkdir(mode=0o700,exist_ok=True)
def port():
 with socket.socket()as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def private(path,data):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
 with os.fdopen(fd,'w')as f:f.write(data)
def main():
 msfport=port();zapport=port();password=secrets.token_urlsafe(32);zkey=secrets.token_urlsafe(32)
 key=PRIVATE/'rpc.key';cert=PRIVATE/'rpc.crt';combined=PRIVATE/'rpc.pem'
 subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True);key.chmod(0o600);private(combined,cert.read_text()+key.read_text())
 cfg={'port':msfport,'username':'hex_owned_fixture','password':password,'certificate':str(combined)};private(PRIVATE/'rpc.json',json.dumps(cfg))
 configs={'metasploit':{'url':f'https://127.0.0.1:{msfport}','username':cfg['username'],'password':password,'caFile':str(cert)},'zap':{'url':f'http://127.0.0.1:{zapport}','token':zkey}}
 config=Path.home()/'.config/hexbounty/kali-host-agent/applications.json'
 if config.exists():
  old=json.loads(config.read_text())
  if '--retry-owned-fixture'not in sys.argv or old.get('metasploit',{}).get('username')!='hex_owned_fixture' or old.get('metasploit',{}).get('caFile')!=str(cert):raise ValueError('refuse to overwrite operator application configuration')
  backup=PRIVATE/('applications-attempt-'+str(time.time_ns())+'.json');private(backup,config.read_text())
  configs={**old,**configs}
 private(config,json.dumps(configs));private(PRIVATE/'zap.properties','api.key='+zkey+'\napi.disablekey=false\nautoupdate.checkOnStart=false\nautoupdate.downloadNewRelease=false\nautoupdate.downloadNewAddons=false\nautoupdate.installAddonUpdates=false\n')
 processes=[];result={'remote':'NOT RUN','metasploit':{},'zap':{}};bridge=Bridges()
 try:
  for app,argv in [('metasploit',['/usr/share/metasploit-framework/ruby',str(Path(__file__).with_name('metasploit_readonly_fixture.rb')),str(PRIVATE/'rpc.json')]),('zap',['/usr/bin/zaproxy','-daemon','-silent','-host','127.0.0.1','-port',str(zapport),'-dir',str(PRIVATE/'zap-state'),'-configfile',str(PRIVATE/'zap.properties')])]:
   log=open(PRIVATE/(app+'.log'),'ab');log.close();log=open(PRIVATE/(app+'.log'),'ab');os.chmod(log.name,0o600)
   env={**os.environ,'HOME':str(PRIVATE),'JAVA_TOOL_OPTIONS':'-Xmx384m -XX:ActiveProcessorCount=2'};p=subprocess.Popen(argv,stdout=log,stderr=log,start_new_session=True,env=env);processes.append(p);deadline=time.time()+100
   while True:
    try:health=bridge.call(app,'health');break
    except (OSError,ValueError,KeyError):
     if p.poll()is not None:raise RuntimeError(app+' native service exited; see private diagnostics')
     if time.time()>deadline:raise TimeoutError(app+' readiness timeout')
     time.sleep(1)
   result[app]['health']=health
   if app=='metasploit':
    for action,params in [('search',{'query':'type:auxiliary name:http_version'}),('info',{}),('options',{}),('jobs',{}),('sessions',{})]:
     try:result[app][action]=bridge.call(app,action,params)
     except ValueError as e:result[app][action]={'unavailable':str(e)}
    result[app]['database']='disabled for isolated discovery; existing PostgreSQL untouched'
   else:
    for action in ['sites','passive-status','alerts']:result[app][action]=bridge.call(app,action)
   print(app+' native API read-only connectivity PASS',flush=True)
 finally:
  for p in processes:
   if p.poll()is None:
    os.killpg(p.pid,signal.SIGTERM)
    try:p.wait(timeout=8)
    except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
  result['servicesStoppedAfterTest']=True;Path(os.environ.get('HEXB_ACCEPTANCE_OUTPUT',str(ROOT/'docs/phase100-evidence/native-apis.json'))).write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
