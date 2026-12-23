#!/usr/bin/python3
"""Authenticated TLS MCP endpoint. Only fixed, unprivileged local adapters execute."""
import argparse
import collections
import hashlib
import http.client
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import selectors
import signal
import ssl
import socket
import select
from socketserver import TCPServer
import stat
import subprocess
import threading
import time
import urllib.request

import agent
import lab

COMMANDS = {
    'kali_id': ('/usr/bin/id',),
    'kali_whoami': ('/usr/bin/whoami',),
    'kali_uname': ('/usr/bin/uname',),
    'kali_id_version': ('/usr/bin/id', '--version'),
    'kali_whoami_version': ('/usr/bin/whoami', '--version'),
    'kali_uname_version': ('/usr/bin/uname', '--version'),
}
MAX_OUTPUT = 16384
EXECUTION_TIMEOUT = 5
TOOLS = [{
    'name': name, 'description': 'Fixed local Kali host command: ' + ' '.join(argv),
    'inputSchema': {'type': 'object', 'properties': {'target': {'type': 'string', 'enum': ['localhost']}},
                    'required': ['target'], 'additionalProperties': False},
} for name, argv in COMMANDS.items()]


def private_file(path):
    p = Path(path)
    s = p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise ValueError('private file must be owned by agent user with mode 0600')
    return p


class Executor:
    def __init__(self, audit):
        self.audit = private_file(audit)
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(2)
        self.active = {}
        self.seen = collections.deque(maxlen=2048)
        self.recent = collections.deque()
        self.lab = None

    def cancel(self, rid):
        with self.lock:
            stop = self.active.get(rid)
            if stop:
                stop.set()

    def run(self, rid, name, args):
        if os.geteuid() == 0:
            raise ValueError('root execution forbidden')
        if name not in COMMANDS or args != {'target': 'localhost'}:
            raise ValueError('only fixed local allowlisted commands are permitted; shell, root, installation and network commands are disabled')
        if not isinstance(rid, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', rid):
            raise ValueError('execution requires a bounded unique request id')
        argv = COMMANDS[name]
        for part in [Path(argv[0]), Path(argv[0]).parent]:
            s = part.stat()
            if s.st_uid != Path("/usr").stat().st_uid or s.st_uid == os.geteuid() or s.st_mode & 0o022 or os.access(part, os.W_OK):
                raise ValueError('executable must be protected system code')
        if not self.slots.acquire(blocking=False):
            raise ValueError('host concurrency budget exhausted')
        try:
            stop = threading.Event()
            with self.lock:
                now = time.monotonic()
                while self.recent and now-self.recent[0] > 60:
                    self.recent.popleft()
                if rid in self.seen or len(self.recent) >= 60:
                    raise ValueError('replayed request or host execution budget exhausted')
                self.seen.append(rid)
                self.recent.append(now)
                self.active[rid] = stop
            started = time.monotonic()
            output = [bytearray(), bytearray()]
            reason = ''
            with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, cwd='/', start_new_session=True) as proc:
                with selectors.DefaultSelector() as sel:
                    sel.register(proc.stdout, selectors.EVENT_READ, 0)
                    sel.register(proc.stderr, selectors.EVENT_READ, 1)
                    while sel.get_map():
                        if stop.is_set() or time.monotonic()-started > EXECUTION_TIMEOUT:
                            reason = 'cancelled' if stop.is_set() else 'timeout'
                            break
                        for key, _ in sel.select(0.05):
                            chunk = os.read(key.fileobj.fileno(), 4096)
                            if not chunk:
                                sel.unregister(key.fileobj)
                            else:
                                remaining = MAX_OUTPUT-len(output[key.data])
                                output[key.data].extend(chunk[:remaining])
                                if len(chunk) > remaining:
                                    reason = 'output limit exceeded'
                                    break
                        if reason:
                            break
                if reason:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2)
                result = {'stdout': output[0].decode(errors='replace'), 'stderr': output[1].decode(errors='replace'),
                          'exitCode': proc.returncode, 'durationMs': int((time.monotonic()-started)*1000),
                          'executionLocation': 'kali-host', 'effectiveUid': os.geteuid(), 'status': reason or ('complete' if proc.returncode == 0 else 'failed')}
                if reason:
                    result['stderr'] += '\n' + reason
            self.write_audit({'requestId': rid, 'tool': name, 'exitCode': result['exitCode'],
                              'status': result['status'], 'durationMs': result['durationMs'],
                              'outputSha256': hashlib.sha256(bytes(output[0])+bytes(output[1])).hexdigest()})
            return result
        finally:
            with self.lock:
                self.active.pop(rid, None)
            self.slots.release()

    def write_audit(self, entry):
        with self.lock:
            with self.audit.open('a') as out:
                out.write(json.dumps({'time': time.time(), **entry})+'\n')
                out.flush()
                os.fsync(out.fileno())

    def dispatch(self, message):
        if not isinstance(message, dict):
            raise ValueError('invalid request')
        if message.get('jsonrpc') != '2.0':
            raise ValueError('invalid protocol')
        rid = message.get('id')
        if message.get('method') == 'notifications/cancelled':
            params = message.get('params', {})
            self.cancel(params.get('requestId'))
            if self.lab:
                self.lab.cancel_request(params.get('requestId'))
            return None
        if message.get('method') == 'tools/list':
            return {'jsonrpc': '2.0', 'id': rid, 'result': {'tools': agent.TOOLS + TOOLS + (lab.MCP_TOOLS if self.lab else [])}}
        if message.get('method') == 'tools/call':
            params = message.get('params', {})
            if isinstance(params,dict) and params.get('name') in lab.METHODS:
                if self.lab is None: raise ValueError('lab transport is not configured')
                result=self.lab.call(params['name'],params.get('arguments',{}),request_id=rid)
                return {'jsonrpc':'2.0','id':rid,'result':{'content':[{'type':'text','text':json.dumps(result)}],'isError':False}}
            if isinstance(params, dict) and params.get('name') in COMMANDS:
                result = self.run(rid, params['name'], params.get('arguments'))
                return {'jsonrpc': '2.0', 'id': rid, 'result': {'content': [{'type': 'text', 'text': json.dumps(result)}], 'isError': False}}
        return agent.dispatch(message)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # No credentials, request bodies, or tool output in HTTP logs.

    def peer_closed(self):
        try:
            if not select.select([self.connection],[],[],0)[0]:return False
            self.connection.settimeout(.01)
            return self.connection.recv(1)==b''
        except (OSError,ValueError):return True
        finally:
            try:self.connection.settimeout(10)
            except OSError:pass

    def do_POST(self):
        operator = self.path == '/operator/mcp' and bool(getattr(self.server,'operator_token','')) and hmac.compare_digest(self.headers.get('Authorization',''), 'Bearer '+self.server.operator_token)
        normal = self.path in ('/mcp','/v1/chat/completions','/chat/models','/chat/stream','/document/extract','/document/report') and hmac.compare_digest(self.headers.get('Authorization',''), 'Bearer '+self.server.token)
        if not (operator or normal):
            self.server.executor.write_audit({"action":"authentication.denied"})
            self.send_error(403)
            return
        document_slot=None
        try:
            if self.headers.get('Transfer-Encoding') or self.headers.get('Content-Type') != 'application/json':
                raise ValueError('JSON content-length requests required')
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= (15*1024*1024 if self.path=='/document/extract' else 1024*1024 if self.path=='/document/report' else 6*1024*1024 if self.path=='/chat/stream' else 65536):
                raise ValueError('invalid request size')
            if self.path in ('/document/extract','/document/report'):
                if not self.server.document_slots.acquire(blocking=False):raise ValueError('document concurrency budget exhausted')
                document_slot=self.server.document_slots
            self.connection.settimeout(10)
            message = json.loads(self.rfile.read(length))
            if operator:
                from terminal_gateway import operator_dispatch
                reply=operator_dispatch(self.server.terminals,message)
            elif self.path in ('/document/extract','/document/report'):
                import document_gateway
                reply=document_gateway.run(self.path.rsplit('/',1)[1],message)
            elif self.path in ('/chat/models','/chat/stream'):
                import conversation_gateway as chat
                if self.path=='/chat/models':
                    if message!={}:raise ValueError('model discovery accepts no parameters')
                    reply={'models':chat.models()[0]}
                else:
                    model=chat.validate(message,chat.models()[1])
                    if not self.server.inference_slots.acquire(blocking=False):raise ValueError('host inference concurrency budget exhausted')
                    self.server.inference_active.set()
                    try:
                        from inference_guard import lease
                        registry=getattr(self.server.executor,'lab',None)
                        from contextlib import nullcontext
                        with (lease(registry.path.parent/'inference.lock')if registry is not None else nullcontext()):
                            self.send_response(200);self.send_header('Content-Type','application/x-ndjson');self.end_headers()
                            try:
                                for part in chat.stream(message,model,self.peer_closed):
                                    self.wfile.write(json.dumps(part).encode()+b'\n');self.wfile.flush()
                            except (ValueError,OSError) as exc:
                                if isinstance(exc,TimeoutError):message='Local model request timed out'
                                elif isinstance(exc,OSError):message='Connection to local model interrupted'
                                elif str(exc) in ('Model rejected context or output settings','Local model is unavailable'):message=str(exc)
                                elif 'stopped or did not complete' in str(exc):message='Generation ended without a completion marker'
                                else:message='Local model generation failed'
                                self.wfile.write(json.dumps({'error':message}).encode()+b'\n');self.wfile.flush()
                    finally:
                        self.server.inference_active.clear();self.server.inference_slots.release()
                    return
            elif self.path == '/v1/chat/completions':
                if not self.server.inference_slots.acquire(blocking=False):
                    raise ValueError('host inference concurrency budget exhausted')
                active=getattr(self.server,'inference_active',None)
                if active is not None:active.set()
                try:
                    from inference_guard import lease
                    registry=getattr(self.server.executor,'lab',None)
                    if registry is None:reply=model_completion(message,cancelled=self.peer_closed)
                    else:
                        with lease(registry.path.parent/'inference.lock'):reply=model_completion(message,cancelled=self.peer_closed)
                finally:
                    if active is not None:active.clear()
                    self.server.inference_slots.release()
            else:
                reply = self.server.executor.dispatch(message)
            body = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ValueError, OSError, RuntimeError, TypeError, AttributeError) as exc:
            print('Host MCP request rejected: '+type(exc).__name__+(': '+str(exc) if isinstance(exc,ValueError) else ''), file=__import__('sys').stderr, flush=True)
            try:
                self.send_error(400, 'request rejected')
            except OSError:
                pass
        finally:
            if document_slot is not None:document_slot.release()


def model_completion(message,cancelled=None):
    # Fixed local inference destination, no client-controlled URLs/tools or cloud fallback.
    allowed = {'model', 'stream', 'temperature', 'max_tokens', 'response_format', 'chat_template_kwargs', 'messages'}
    if not isinstance(message, dict) or set(message) != allowed:
        raise ValueError('invalid model request')
    if message['model'] != os.environ.get('HEXB_ASSESSMENT_MODEL','hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M') or message['stream'] is not False:
        raise ValueError('unsupported model')
    if type(message['max_tokens']) is not int or not 16 <= message['max_tokens'] <= 256 or message['temperature'] != 0:
        raise ValueError('invalid inference budget')
    if message['response_format'] != {'type': 'json_object'} or message['chat_template_kwargs'] != {'enable_thinking': False}:
        raise ValueError('structured non-thinking output required')
    msgs = message['messages']
    if not isinstance(msgs, list) or len(msgs) != 2 or any(not isinstance(m, dict) or set(m) != {'role', 'content'} or not isinstance(m['content'], str) or len(m['content']) > 12000 for m in msgs):
        raise ValueError('invalid bounded model context')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), agent_no_redirect())
    # Ollama's native think:false and JSON schema are needed by this Heretic model.
    # Adapt back to the controller's existing completion/usage contract.
    context = None
    try:
        context = json.loads(msgs[1]['content'])
    except (ValueError, TypeError):
        pass
    schema = {'type': 'object', 'properties': {'tool': {'type': 'string'}}, 'required': ['tool'], 'additionalProperties': False}
    if isinstance(context, dict) and isinstance(context.get('allowedTools'), list):
        names = context['allowedTools']
        if any(not isinstance(n, str) or len(n) > 32 for n in names) or not 1 <= len(names) <= 16:
            raise ValueError('invalid inference tool allowlist')
        schema = {'type': 'object', 'properties': {'action': {'type': 'string', 'enum': ['tool','stop']},
                  'tool': {'type': 'string', 'enum': names+['']}, 'reason': {'type': 'string'}, 'question': {'type': 'string'}},
                  'required': ['action','tool','reason','question'], 'additionalProperties': False}
    if isinstance(context,dict) and 'availableTools' in context:
        names=context['availableTools'];maximum=context.get('maxTasks')
        if not isinstance(names,list) or not 1<=len(names)<=12 or any(not isinstance(n,str) or n not in lab.BINARIES for n in names) or type(maximum)is not int or not 1<=maximum<=4:raise ValueError('invalid workflow capability bounds')
        constraints=(context.get('previousObservations') or {}).get('approvedConstraints',{}) if isinstance(context.get('previousObservations'),dict) else {}
        ports=constraints.get('ports',[])
        paths=constraints.get('paths',[])
        step={'type':'object','properties':{'tool':{'type':'string','enum':names},'reason':{'type':'string','maxLength':120},'port':{'type':['integer','null'],'minimum':1,'maximum':65535},'scheme':{'type':'string','enum':['','http','https']},'path':{'type':'string','maxLength':200},'dependsOn':{'type':'array','items':{'type':'integer','minimum':0},'maxItems':4}},'required':['tool','reason','dependsOn'],'additionalProperties':False}
        if isinstance(ports,list) and ports and all(type(port)is int and 1<=port<=65535 for port in ports):step['properties']['port']['enum']=[*ports,None]
        if isinstance(paths,list) and paths and all(isinstance(path,str) for path in paths):step['properties']['path']['enum']=[*paths,'']
        step={'type':'object','properties':{'tool':{'type':'string','enum':names},'reason':{'type':'string','maxLength':60},'dependsOn':{'type':'array','items':{'type':'integer','minimum':0},'maxItems':0}},'required':['tool','reason','dependsOn'],'additionalProperties':False}
        schema={'type':'object','properties':{'steps':{'type':'array','items':step,'maxItems':maximum},'summary':{'type':'string','maxLength':1000}},'required':['steps','summary'],'additionalProperties':False}
    if isinstance(context,dict) and 'browserCandidates' in context:
        names=context['browserCandidates']
        if not isinstance(names,list)or not 1<=len(names)<=8 or any(not isinstance(n,str)or not re.fullmatch('[a-z][a-z0-9_-]{0,31}',n)for n in names):raise ValueError('invalid browser candidates')
        schema={'type':'object','properties':{'actionIds':{'type':'array','items':{'type':'string','enum':names},'maxItems':8},'reason':{'type':'string','maxLength':160}},'required':['actionIds','reason'],'additionalProperties':False}
    native = {'model': message['model'], 'messages': msgs, 'stream': False, 'think': False, 'format': schema,
              'options': {'num_ctx': 2048, 'num_predict': message['max_tokens'], 'temperature': 0}}
    if cancelled is not None:native['stream']=True
    if cancelled is not None and cancelled():raise ValueError('inference cancelled')
    req = urllib.request.Request('http://172.18.0.1:11434/api/chat', data=json.dumps(native).encode(), headers={'Content-Type': 'application/json'})
    if cancelled is None:
        with opener.open(req, timeout=125) as response:raw=response.read(32769)
        if len(raw)>32768:raise ValueError('model response exceeds limit')
        result=json.loads(raw)
    else:
        connection=http.client.HTTPConnection('172.18.0.1',11434,timeout=5)
        connection.connect();connection.sock.settimeout(245)
        finished=threading.Event();aborted=threading.Event()
        def monitor():
            while not finished.wait(.05):
                if cancelled():
                    aborted.set()
                    try:connection.sock.shutdown(socket.SHUT_RDWR)
                    except (OSError,AttributeError):pass
                    return
        watcher=threading.Thread(target=monitor,daemon=True);watcher.start()
        try:
            if cancelled():raise ValueError('inference cancelled')
            connection.request('POST','/api/chat',body=req.data,headers={'Content-Type':'application/json'})
            response=connection.getresponse()
            if response.status!=200:raise ValueError('local model HTTP status '+str(response.status))
            content='';result={};started=time.monotonic()
            while True:
                if aborted.is_set() or time.monotonic()-started>240:raise ValueError('inference cancelled or expired')
                raw=response.readline(32769)
                if not raw:raise ValueError('inference stream ended before completion')
                if len(raw)>32768:raise ValueError('model response exceeds limit')
                part=json.loads(raw);content+=part.get('message',{}).get('content','')
                if len(content)>16384:raise ValueError('model output exceeds limit')
                if part.get('done'):
                    result={**part,'message':{'content':content}};break
        finally:
            finished.set();connection.close();watcher.join(.2)
    return {'choices': [{'finish_reason': result.get('done_reason') if result.get('done') else 'incomplete',
                         'message': {'content': result.get('message', {}).get('content','')}}],
            'usage': {'prompt_tokens': result.get('prompt_eval_count',0), 'completion_tokens': result.get('eval_count',0)}}



class agent_no_redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class UnixHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = 0


def main():
    if os.geteuid() == 0:
        raise SystemExit('refusing root host-agent service')
    p = argparse.ArgumentParser()
    p.add_argument('--bind', default='127.0.0.1')
    p.add_argument('--port', type=int, default=8550)
    p.add_argument('--unix-socket')
    p.add_argument('--shared-socket', action='store_true')
    p.add_argument('--lab-registry')
    p.add_argument('--operator-token')
    for name in ['cert', 'key', 'token', 'audit']:
        p.add_argument('--'+name, required=True)
    args = p.parse_args()
    private_file(args.key)
    token = private_file(args.token).read_text().strip()
    if len(token) < 32:
        raise ValueError('host-agent token is missing or too short')
    if args.unix_socket:
        socket_path = Path(args.unix_socket)
        if socket_path.exists():
            if not stat.S_ISSOCK(socket_path.lstat().st_mode) or socket_path.lstat().st_uid != os.geteuid():
                raise ValueError('unsafe socket path')
            socket_path.unlink()
        server = UnixHTTPServer(args.unix_socket, Handler)
        # A named default ACL on the private parent grants only the mapped app UID.
        # Preserve that inherited ACL; the service's user namespace cannot add host UIDs.
        os.chmod(args.unix_socket, 0o660 if args.shared_socket else 0o600)
    else:
        server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.daemon_threads = True
    server.token = token
    server.executor = Executor(args.audit)
    server.operator_token=''
    if args.operator_token:
        from terminal_gateway import Terminals
        server.operator_token=private_file(args.operator_token).read_text().strip()
        if len(server.operator_token)<32 or hmac.compare_digest(server.operator_token,token) or not args.lab_registry:raise ValueError('distinct operator token and private registry required')
        server.terminals=Terminals(Path(args.lab_registry).parent/'terminals',server.executor.write_audit)
    server.document_slots = threading.BoundedSemaphore(1)
    server.inference_slots = threading.BoundedSemaphore(1)
    server.inference_active=threading.Event()
    if args.lab_registry:
        server.executor.lab=lab.Registry(args.lab_registry,server.executor.write_audit)
        server.executor.lab.model_busy=server.inference_active.is_set
        if args.operator_token:
            server.terminals.lab=server.executor.lab
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    # Warm the expensive version probe before accepting latency-bounded inventory RPCs.
    import zap_runner
    zap_health=zap_runner.health()
    server.executor.write_audit({'action':'lab.zap.runtime','available':zap_health['available'],'version':zap_health['version'],'reason':zap_health.get('reason','')})
    server.serve_forever()

if __name__ == '__main__':
    main()
