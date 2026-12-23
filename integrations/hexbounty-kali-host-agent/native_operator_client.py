"""Fixed human-only service client. Not advertised to model tools."""
import http.client,json,os,pwd,socket,stat,struct
from pathlib import Path
# Typed adapters intentionally receive a disposable HOME. Service credentials
# belong to the OS account, never to that execution workspace or caller input.
CONFIG=Path(pwd.getpwuid(os.geteuid()).pw_dir)/'.config/hexbounty/native-operator/config.json'
def call(args):
 from native_operator import private
 cfg=json.loads(private(CONFIG).read_text());path=Path(cfg['socket']);st=path.lstat()
 if not stat.S_ISSOCK(st.st_mode)or st.st_uid!=os.geteuid()or stat.S_IMODE(st.st_mode)!=0o600:raise ValueError('native operator endpoint protection mismatch')
 raw=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);raw.settimeout(10);raw.connect(str(path));pid,uid,_=struct.unpack('3i',raw.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 if uid!=cfg['operatorUid']or uid!=os.geteuid():raw.close();raise ValueError('native operator peer mismatch')
 client=http.client.HTTPConnection('localhost',timeout=10);client.sock=raw
 try:
  client.request('POST','/operator/session',json.dumps(args),{'Content-Type':'application/json','Authorization':'Bearer '+private(cfg['tokenFile']).read_text().strip()});response=client.getresponse();data=response.read(524289)
  if response.status!=200 or len(data)>524288:raise ValueError('native operator request unavailable or denied')
  result=json.loads(data)
  if isinstance(result,dict):result['servicePeer']={'pid':pid,'uid':uid,'identityBinding':'SO_PEERCRED + private operator token'}
  return result
 finally:client.close()
