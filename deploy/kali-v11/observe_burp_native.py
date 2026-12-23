#!/usr/bin/env python3
"""Bounded read-only observation of operator-controlled native Burp transitions."""
import argparse,http.client,json,os,stat,time
from pathlib import Path

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--seconds',type=int,default=120);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
 if not 1<=args.seconds<=300:raise ValueError('observation must be bounded to 1..300 seconds')
 config=Path.home()/'.local/share/hexbounty/phase100-apps/burp.properties';st=config.lstat()
 if config.is_symlink()or not stat.S_ISREG(st.st_mode)or st.st_uid!=os.getuid()or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError('private operator configuration required')
 cfg=dict(line.split('=',1)for line in config.read_text().splitlines()if '='in line and not line.lstrip().startswith('#'));port=int(cfg['port']);token=cfg['token']
 if not 1024<=port<=65535 or len(token)<32:raise ValueError('bridge configuration invalid')
 def get(path):
  c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
  try:
   c.request('GET',path,headers={'Authorization':'Bearer '+token});r=c.getresponse();raw=r.read(16385)
   if r.status!=200 or len(raw)>16384:raise ValueError('native endpoint did not return bounded authenticated metadata')
   return json.loads(raw)
  finally:c.close()
 result={'durationBoundSeconds':args.seconds,'operatorConfiguredOrigin':cfg['origin'],'transitions':[],'positiveHistoryObserved':False,'nativeUnloadClaimed':False};started=time.monotonic();previous=None
 try:
  while time.monotonic()-started<args.seconds:
   try:
    status=get('/status');state={'state':'AUTHENTICATED','nativeOrigin':status['scopeOrigin'],'version':status['version']}
    if status['scopeOrigin']==cfg['origin']:
     history=get('/history');owned=[h for h in history.get('history',[])if h.get('url','').startswith(cfg['origin']+'/')]
     if owned:result['positiveHistoryObserved']=True;result['history']=history
   except ConnectionRefusedError:state={'state':'NO_LISTENER'}
   except (OSError,ValueError,KeyError):state={'state':'UNAVAILABLE'}
   if state!=previous:
    previous=state;result['transitions'].append({'elapsedSeconds':round(time.monotonic()-started,3),**state});print(json.dumps(result['transitions'][-1]),flush=True)
   if result['positiveHistoryObserved']:break
   time.sleep(.5)
 finally:
  result['durationSeconds']=round(time.monotonic()-started,3);args.output.write_text(json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
