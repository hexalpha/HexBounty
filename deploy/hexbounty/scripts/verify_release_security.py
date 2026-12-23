#!/usr/bin/env python3
"""Local authenticated/unauthenticated checks; no target tools are dispatched."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
from accept_phase58 import BASE,request,session


def main():
    dest=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/release-evidence')))
    private=Path.home()/'.config/hexbounty/kali-host-agent';sock=Path.home()/'.local/share/hexbounty/kali-mcp/run/agent.sock'
    class LocalTLS(http.client.HTTPSConnection):
        def connect(self):
            raw=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);raw.settimeout(5);raw.connect(str(sock));self.sock=self._context.wrap_socket(raw,server_hostname='127.0.0.1')
    def discover(token=None):
        c=LocalTLS('127.0.0.1',context=ssl.create_default_context(cafile=str(private/'server.crt')),timeout=5)
        try:
            headers={'Content-Type':'application/json'}
            if token is not None:headers['Authorization']='Bearer '+token
            c.request('POST','/mcp',json.dumps({'jsonrpc':'2.0','id':'release-readonly','method':'tools/list'}),headers);r=c.getresponse();return r.status,r.read()
        finally:c.close()
    missing,_=discover();invalid,_=discover('invalid-local-release-token');valid,raw=discover((private/'token').read_text().strip())
    assert missing in [401,403] and invalid in [401,403] and valid==200
    names=[t['name'] for t in json.loads(raw)['result']['tools']];assert 'lab_recover' in names and not set(names)&{'shell','sudo','apt','execute_shell'}
    anon=request(session(),'/api/v1/hex/workspace/assessment-status')[0];assert anon in [401,403]
    foreign=request(session(),'/api/v1/auth/dev-auto-login',{}, {'Origin':'https://untrusted.invalid','Sec-Fetch-Site':'cross-site'})[0];assert foreign in [401,403]
    client=session();assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    pipeline=json.loads((dest/'pipeline.json').read_text());root='/api/v1/hex/workspace/runs/'+pipeline['runId']+'/lab'
    code,_,raw=request(client,root);assert code==200
    state=json.loads(raw)['data'];assert not state['connection']['connected']
    denied=request(client,root+'/operations',{'tool':'lab_curl','port':pipeline['ports'][0]})[0];assert denied==400
    result={'verifiedTLS':True,'transport':'TLS over private Unix socket','mcpMissingCredential':missing,'mcpInvalidCredential':invalid,'mcpAuthenticatedDiscovery':valid,'structuredToolCount':len(names),'unrestrictedShellExposed':False,'anonymousWorkspaceDenied':anon,'crossOriginDevLoginDenied':foreign,'sameOriginDevLogin':200,'revokedScopeProposalDenied':denied,'remoteTargetTrafficSent':False}
    (dest/'security.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))

if __name__=='__main__':main()
