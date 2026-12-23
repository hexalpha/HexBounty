"""Owned loopback-only DNS/HTTP/TLS/passive fixtures. No forwarding or external sockets."""
import contextlib
import http.server
import ipaddress
import json
from pathlib import Path
import socketserver
import ssl
import struct
import subprocess
import threading
from urllib.parse import parse_qs,urlsplit


def certificates(folder):
    folder=Path(folder)
    commands=[['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(folder/'ca.key'),'-out',str(folder/'ca.pem'),'-subj','/CN=HexBounty owned fixture CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'],['req','-new','-newkey','rsa:2048','-nodes','-keyout',str(folder/'server.key'),'-out',str(folder/'server.csr'),'-subj','/CN=fixture.test']]
    for args in commands:subprocess.run(['/usr/bin/openssl',*args],capture_output=True,check=True,timeout=10)
    (folder/'server.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:fixture.test,DNS:crt.sh,IP:127.0.0.1\n')
    subprocess.run(['/usr/bin/openssl','x509','-req','-in',str(folder/'server.csr'),'-CA',str(folder/'ca.pem'),'-CAkey',str(folder/'ca.key'),'-CAcreateserial','-days','1','-extfile',str(folder/'server.ext'),'-out',str(folder/'server.pem')],capture_output=True,check=True,timeout=10)
    for name in ['ca.key','server.key']:(folder/name).chmod(0o600)
    return (folder/'ca.pem').read_text()

class TCP(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True

class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        def read(size):
            result=b''
            while len(result)<size:
                chunk=self.request.recv(size-len(result))
                if not chunk:raise OSError('closed DNS fixture')
                result+=chunk
            return result
        try:
            size=struct.unpack('!H',read(2))[0]
            if size>512:return
            query=read(size);offset=12;labels=[]
            while query[offset]:
                size=query[offset];offset+=1
                if size>63:return
                labels.append(query[offset:offset+size].decode());offset+=size
            offset+=1;kind=struct.unpack('!H',query[offset:offset+2])[0];end=offset+4
            name='.'.join(labels).lower();self.server.queries.append((name,kind))
            answer=b'';found=name=='fixture.test'
            if found and kind==1:answer=b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+ipaddress.ip_address(self.server.address).packed
            response=query[:2]+struct.pack('!HHHHH',0x8400 if found else 0x8403,1,int(bool(answer)),0,0)+query[12:end]+answer
            self.request.sendall(struct.pack('!H',len(response))+response)
        except (OSError,ValueError,IndexError,struct.error):return

class Web(http.server.BaseHTTPRequestHandler):
    server_version='OwnedFixture/1.0'
    def do_HEAD(self):
        self.server.requests.append(self.path)
        if self.path=='/disconnect':
            import socket
            self.close_connection=True
            self.connection.shutdown(socket.SHUT_RDWR);self.connection.close();return
        if self.path=='/hold':self.server.hold.wait(6)
        if self.path=='/slow':
            import time
            time.sleep(3)
        status=302 if self.path=='/redirect' else 200
        self.send_response(status)
        if status==302:self.send_header('Location','http://outside.invalid/')
        self.send_header('Content-Type','text/html');self.send_header('X-Powered-By','OwnedFixture');self.send_header('Set-Cookie','session=fixture-private-value');self.end_headers()
    def do_GET(self):
        self.do_HEAD()
        try:self.wfile.write(b'<html><title>Owned isolated assessment fixture</title></html>')
        except OSError:pass
    def log_message(self,*_):pass

from passive_mediator import Passive, configure as configure_passive

class OwnedFixtures:
    def __init__(self,folder):
        self.folder=Path(folder);self.ca=certificates(folder)
        self.tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);self.tls.load_cert_chain(self.folder/'server.pem',self.folder/'server.key')
        self.dns=TCP(('127.0.0.1',0),DNS);self.dns.address='127.0.0.1';self.dns.queries=[]
        self.http=http.server.ThreadingHTTPServer(('127.0.0.1',0),Web);self.http.daemon_threads=True;self.http.requests=[];self.http.hold=threading.Event()
        self.https=http.server.ThreadingHTTPServer(('127.0.0.1',0),Web);self.https.daemon_threads=True;self.https.requests=[];self.https.hold=threading.Event();self.https.socket=self.tls.wrap_socket(self.https.socket,server_side=True)
        self.passive=http.server.ThreadingHTTPServer(('127.0.0.1',0),Passive);self.passive.daemon_threads=True;configure_passive(self.passive,self.tls,'fixture.test')
        self.servers=[self.dns,self.http,self.https,self.passive]
        for server in self.servers:threading.Thread(target=server.serve_forever,daemon=True).start()
    def close(self):
        for server in self.servers:server.shutdown();server.server_close()
    def scope(self):
        import time
        return {'platform':'LOCAL_LAB','machine':'Owned controlled DNS/HTTP/TLS/passive fixtures','targetIp':'127.0.0.1','targetDomain':'fixture.test','ports':[self.dns.server_address[1],self.http.server_port,self.https.server_port,self.passive.server_port],'dnsPort':self.dns.server_address[1],'passiveProxyPort':self.passive.server_port,'tlsCaPem':self.ca,'startsAt':time.time()-1,'expiresAt':time.time()+1200,'vpnInterface':'lo','permissionReference':'operator:phase61-owned-local-fixtures','declaration':'I own these isolated loopback fixtures and authorize only bounded checks and nonforwarding passive-source fixture queries.','providerRulesConfirmed':True,'passiveSourcesConfirmed':True,'methods':['lab_nmap','lab_curl','lab_openssl','lab_nuclei','lab_dig','lab_subfinder'],'paths':['/','/slow','/redirect','/hold','/disconnect'],'toolDefaults':{'lab_curl':{'port':self.http.server_port,'scheme':'http','path':'/'},'lab_dig':{'port':self.dns.server_address[1]},'lab_openssl':{'port':self.https.server_port},'lab_nuclei':{'port':self.http.server_port,'scheme':'http'},'lab_subfinder':{},'lab_nmap':{'ports':[self.http.server_port]}},'maxOperations':16,'aiAuthorized':True,'assignmentConfirmed':True}
