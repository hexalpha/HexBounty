"""Nonforwarding owned passive fixture mediator; no upstream connection capability.

This is deliberately not a general HTTPS proxy. It accepts one fixed CRT.sh
query for a declared .test root and serves synthetic certificate metadata.
"""
import http.server
import json
import threading
from urllib.parse import parse_qs,urlsplit


def permitted_query(method,path,root):
    try:
        url=urlsplit(path)
        return method=='GET' and not url.scheme and not url.netloc and url.path=='/' and not url.fragment and parse_qs(url.query,keep_blank_values=True,strict_parsing=True)=={'q':['%.'+root],'output':['json']}
    except ValueError:return False


class Passive(http.server.BaseHTTPRequestHandler):
    def do_CONNECT(self):
        with self.server.budget_lock:
            accepted=self.path=='crt.sh:443' and self.server.attempts<4
            self.server.attempts+=1
        if not accepted:
            self.server.denials.append('CONNECT destination or request budget');self.send_error(403);return
        self.server.count+=1;self.send_response(200);self.end_headers()
        try:
            conn=self.server.tls.wrap_socket(self.connection,server_side=True);conn.settimeout(5)
            with conn:
                with conn.makefile('rb') as reader:
                    line=reader.readline(4097)
                    if len(line)>4096:raise ValueError('request too long')
                    method,path,version=line.decode().strip().split(' ')
                    size=len(line)
                    while True:
                        header=reader.readline(4097);size+=len(header)
                        if size>8192 or len(header)>4096:raise ValueError('headers too long')
                        if header in [b'\r\n',b'\n',b'']:break
                    allowed=version in ['HTTP/1.0','HTTP/1.1'] and permitted_query(method,path,self.server.root)
                    if not allowed:
                        self.server.denials.append('Exact owned root query required');body=b'[]';status=b'403 Forbidden'
                    else:
                        root=self.server.root
                        body=json.dumps([{'name_value':f'api.{root}\napi.{root}\noutside.invalid\n*.wild.{root}','common_name':'api.'+root}]).encode();status=b'200 OK'
                    self.server.paths.append(path)
                    conn.sendall(b'HTTP/1.1 '+status+b'\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
        except (OSError,ValueError):self.server.denials.append('Malformed or incomplete bounded request')

    def log_message(self,*_):pass


def configure(server,tls,root):
    import scope
    root=scope.domain(root)
    if not root.endswith('.test'):raise ValueError('mediator accepts only owned reserved test fixtures')
    server.root=root;server.tls=tls;server.count=0;server.attempts=0;server.paths=[];server.denials=[];server.budget_lock=threading.Lock()
