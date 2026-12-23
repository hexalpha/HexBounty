#!/usr/bin/env python3
"""Try the installed Burp developer-extension interface; never accept a license prompt."""
import http.client,json,os,secrets,signal,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];PRIVATE=Path.home()/'.local/share/hexbounty/phase100-apps';PRIVATE.mkdir(mode=0o700,exist_ok=True)
def main():
 config=PRIVATE/'burp.properties';token=secrets.token_urlsafe(32);fd=os.open(config,os.O_CREAT|os.O_WRONLY|os.O_TRUNC,0o600)
 with os.fdopen(fd,'w')as f:f.write('token='+token+'\norigin=http://127.0.0.1:1\nport=8556\n')
 jar=Path.home()/'.local/share/hexbounty/phase100-build/hexbounty-burp-bridge.jar';log=open(PRIVATE/'burp.log','ab');os.chmod(log.name,0o600)
 p=subprocess.Popen(['/usr/bin/java','-Djava.awt.headless=true','-Xmx512m','-XX:ActiveProcessorCount=2','-cp','/usr/share/burpsuite/burpsuite.jar:'+str(jar),'burp.StartBurp','--use-defaults','--disable-auto-update','--data-dir='+str(PRIVATE/'burp-data'),'--developer-extension-class-name=HexBountyBridge'],env={**os.environ,'HEXB_BURP_BRIDGE_CONFIG':str(config)},stdout=log,stderr=log,start_new_session=True)
 receipt={'interface':'installed Montoya developer-extension classpath','bridgeCompiled':True,'nativeConnected':False,'licenseBypassed':False,'remote':'NOT RUN'}
 try:
  end=time.time()+35
  while time.time()<end and p.poll()is None:
   try:
    c=http.client.HTTPConnection('127.0.0.1',8556,timeout=1);c.request('GET','/status',headers={'Authorization':'Bearer '+token});r=c.getresponse();raw=r.read(65536);c.close()
    if r.status==200:receipt.update(nativeConnected=True,status=json.loads(raw));break
   except OSError:pass
   time.sleep(.5)
  if not receipt['nativeConnected']:receipt['blocker']='Installed Burp did not initialize Montoya in headless mode; operator GUI extension loading/normal license setup is required. No simulated native pass.'
 finally:
  if p.poll()is None:
   os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=2)
  receipt['exitCode']=p.returncode;receipt['stoppedAfterTest']=True;(ROOT/'docs/phase100-evidence/burp.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))
if __name__=='__main__':main()
