"""Dedicated account worker. Private UDS, SO_PEERCRED, fixed reviewed profiles only."""
import argparse,json,os,pwd,socket,sqlite3,struct,tempfile,threading,time,uuid
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingUnixStreamServer
from pathlib import Path
from cli_profiles import profiles,run_profile
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_POST(self):
  try:
   pid,uid,gid=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   if uid!=self.server.operator_uid:raise ValueError('peer denied')
   n=int(self.headers.get('Content-Length','0'))
   if self.path!='/execute'or self.headers.get('Transfer-Encoding')or not 0<n<4096:raise ValueError('invalid request')
   value=json.loads(self.rfile.read(n))
   if set(value)!={'executionId','profileId'}or not all(isinstance(v,str)and 1<=len(v)<=100 and all(c.isalnum()or c in '-_'for c in v)for v in value.values()):raise ValueError('invalid profile request')
   if not self.server.slots.acquire(False):raise ValueError('worker budget exhausted')
   try:
    with sqlite3.connect(self.server.ledger)as db:
     old=db.execute('SELECT body FROM executions WHERE id=?',(value['executionId'],)).fetchone()
     if old:
      result=json.loads(old[0]);result['replayed']=True
     else:
      db.execute('INSERT INTO executions VALUES(?,?)',(value['executionId'],json.dumps({'status':'needs_review','executed':False,'reason':'claimed; completion unknown, no redispatch'})));db.commit()
      with tempfile.TemporaryDirectory(dir=self.server.workspace)as folder:result=run_profile(value['profileId'],folder,self.server.profile_dir)
      result.update(executionId=value['executionId'],dedicatedAccount=True)
      db.execute('UPDATE executions SET body=? WHERE id=?',(json.dumps(result),value['executionId']))
   finally:self.server.slots.release()
   raw=json.dumps(result).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  except (ValueError,OSError,KeyError,TypeError):self.send_error(400,'worker request denied')
def main():
 p=argparse.ArgumentParser();p.add_argument('--operator-uid',type=int,required=True);p.add_argument('--socket',required=True);p.add_argument('--state',required=True);p.add_argument('--profiles',required=True);args=p.parse_args()
 if os.geteuid()==0 or os.geteuid()==args.operator_uid or pwd.getpwuid(os.geteuid()).pw_name!='hexbounty-ai':raise ValueError('dedicated hexbounty-ai non-root account required')
 root=Path(args.state);root.mkdir(mode=0o700,exist_ok=True);os.umask(0o077)
 with sqlite3.connect(root/'executions.sqlite')as db:db.execute('CREATE TABLE IF NOT EXISTS executions(id TEXT PRIMARY KEY,body TEXT)')
 path=Path(args.socket)
 if path.exists():path.unlink()
 server=ThreadingUnixStreamServer(str(path),Handler);os.chmod(path,0o660);server.operator_uid=args.operator_uid;server.workspace=root;server.ledger=root/'executions.sqlite';server.profile_dir=args.profiles;server.slots=threading.BoundedSemaphore(2);server.daemon_threads=True;server.serve_forever()
if __name__=='__main__':main()
