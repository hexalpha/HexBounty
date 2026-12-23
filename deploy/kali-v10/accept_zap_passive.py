#!/usr/bin/env python3
"""Real ZAP passive processing of one owned loopback HTTP fixture, no active scan."""
import http.client,json,os,signal,subprocess,sys,threading,time
from http.server import ThreadingHTTPServer
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from test_applications_v10 import Fixture
from application_bridges import Bridges
private=Path.home()/'.local/share/hexbounty/phase100-apps'
def main():
 bridge=Bridges();_,url=bridge.config('zap');server=ThreadingHTTPServer(('127.0.0.1',0),Fixture);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();log=open(private/'zap-passive.log','ab');os.chmod(log.name,0o600)
 p=subprocess.Popen(['/usr/bin/zaproxy','-daemon','-silent','-host','127.0.0.1','-port',str(url.port),'-dir',str(private/'zap-passive-state'),'-configfile',str(private/'zap.properties')],env={**os.environ,'HOME':str(private),'JAVA_TOOL_OPTIONS':'-Xmx384m -XX:ActiveProcessorCount=2'},stdout=log,stderr=log,start_new_session=True);receipt={'remote':'NOT RUN','activeScanRequested':False,'externalTrafficRequested':False}
 try:
  deadline=time.time()+90
  while True:
   try:receipt['health']=bridge.call('zap','health');break
   except (OSError,ValueError):
    if p.poll()is not None:raise RuntimeError('native ZAP exited')
    if time.time()>deadline:raise TimeoutError('ZAP readiness')
    time.sleep(.5)
  target=f'http://127.0.0.1:{server.server_port}/item?id=1';c=http.client.HTTPConnection('127.0.0.1',url.port,timeout=5);c.request('GET',target);r=c.getresponse();raw=r.read(65536);assert r.status==200 and b'owned-benign-row'in raw;c.close();receipt.update(target=target,proxiedHTTPStatus=200,proxiedResponseSha256=__import__('hashlib').sha256(raw).hexdigest())
  deadline=time.time()+20
  while True:
   status=bridge.call('zap','passive-status');receipt['passiveStatus']=status
   if status['result'].get('recordsToScan')=='0':break
   if time.time()>deadline:raise TimeoutError('passive analysis drain')
   time.sleep(.3)
  receipt['sites']=bridge.call('zap','sites');receipt['alerts']=bridge.call('zap','alerts');receipt['PASS']=True
 finally:
  server.shutdown();server.server_close();thread.join(timeout=2)
  if p.poll()is None:
   os.killpg(p.pid,signal.SIGTERM)
   try:p.wait(timeout=8)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
  receipt['stoppedAfterTest']=True;Path(os.environ.get('HEXB_ACCEPTANCE_OUTPUT',str(ROOT/'docs/phase100-evidence/zap-passive.json'))).write_text(json.dumps(receipt,indent=2)+'\n')
 print('Native ZAP owned passive-analysis PASS')
if __name__=='__main__':main()
