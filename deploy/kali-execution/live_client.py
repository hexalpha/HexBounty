"""Authenticated strict-CA HTTPS acceptance client. No credentials in outputs."""
import http.cookiejar,json,ssl,time,urllib.error,urllib.request
from pathlib import Path
BASE='https://127.0.0.1:8547';PREFIX='/api/v1/hex/workspace';ROOT=Path(__file__).resolve().parents[2];D=ROOT/'docs/kali-execution';ca=Path.home()/'.local/share/hexbounty/phase47/lab-ca.crt';client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))))
def raw(path,data=None,method=None):
 r=urllib.request.Request(BASE+path,None if data is None else json.dumps(data).encode(),{'Content-Type':'application/json','Origin':BASE,'Sec-Fetch-Site':'same-origin'},method=method or('POST'if data is not None else'GET'))
 try:
  with client.open(r,timeout=45)as reply:return reply.status,reply.read()
 except urllib.error.HTTPError as e:return e.code,e.read()
def login():assert raw('/api/v1/auth/dev-auto-login',{})[0]==200

def call(path,data=None,codes=(200,),method=None):
 code,body=raw(PREFIX+path,data,method)
 if code not in codes:raise AssertionError((path,code,body[:200]))
 return json.loads(body).get('data')

def wait(path,predicate,seconds=160):
 until=time.monotonic()+seconds
 while True:
  value=call(path)
  if predicate(value):return value
  if time.monotonic()>until:raise AssertionError(('acceptance timeout',path))
  time.sleep(.15)

def save(name,value):(D/name).write_text(json.dumps(value,indent=2)+'\n')
login()
