"""TEST ONLY: isolated authenticated loopback MCP + owned HTTP fixture.

Not used by the deployed service. The local_fixture option permits only 127/8,
never HTB, THM, a private network address, or an external target.
"""
import http.server
import json
from pathlib import Path
import ssl
import sys
import threading
import transport
import lab

class HTTP(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200);self.send_header('X-Fixture','owned-isolated');self.send_header('Set-Cookie','fixture-only');self.end_headers()
    def do_GET(self):
        self.do_HEAD();self.wfile.write(b'Owned loopback fixture, not an online lab')
    def log_message(self,*args):pass

class FixtureRegistry(lab.Registry):
    def capabilities(self):
        return [c for c in super().capabilities() if c['name']=='lab_curl']

if __name__=='__main__':
    folder=Path(sys.argv[1]);token=transport.private_file(folder/'token').read_text().strip()
    http=http.server.ThreadingHTTPServer(('127.0.0.1',0),HTTP)
    threading.Thread(target=http.serve_forever,daemon=True).start()
    server=transport.ThreadingHTTPServer(('127.0.0.1',0),transport.Handler)
    server.daemon_threads=True;server.token=token;server.executor=transport.Executor(folder/'audit')
    server.executor.lab=FixtureRegistry(folder/'lab.sqlite',server.executor.write_audit,local_fixture=True)
    server.inference_slots=threading.BoundedSemaphore(1)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(folder/'cert.pem',folder/'key.pem')
    server.socket=ctx.wrap_socket(server.socket,server_side=True)
    print(json.dumps({'agentPort':server.server_port,'httpPort':http.server_port}),flush=True)
    server.serve_forever()
