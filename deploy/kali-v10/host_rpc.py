"""Private TLS-over-UDS acceptance client. Never prints credentials."""
import http.client,json,socket,ssl,uuid
from pathlib import Path
HOME=Path.home()
def rpc(name,args,operator=False,token_override=None):
 context=ssl.create_default_context(cafile=str(HOME/'.config/hexbounty/kali-host-agent/server.crt'));raw=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);raw.settimeout(40);raw.connect(str(HOME/'.local/share/hexbounty/kali-mcp/run/agent.sock'));stream=context.wrap_socket(raw,server_hostname='127.0.0.1')
 token=(HOME/('.config/hexbounty/kali-host-agent/labs/operator.token'if operator else'.config/hexbounty/kali-host-agent/token')).read_text().strip()if token_override is None else token_override
 c=http.client.HTTPSConnection('127.0.0.1',context=context,timeout=40);c.sock=stream;payload={'jsonrpc':'2.0','id':uuid.uuid4().hex,'method':'tools/call','params':{'name':name,'arguments':args}};c.request('POST','/operator/mcp'if operator else'/mcp',json.dumps(payload),{'Authorization':'Bearer '+token,'Content-Type':'application/json'});r=c.getresponse();data=r.read(2000000);c.close()
 if r.status!=200:return r.status,None
 reply=json.loads(data)
 if reply.get('result',{}).get('isError'):raise ValueError(reply['result']['content'][0]['text'])
 return r.status,json.loads(reply['result']['content'][0]['text'])
