"""Shared bounded process runner. Never interprets caller input as shell code."""
import os
import artifacts
import content_discovery
import json
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time
import tempfile

_HEADERS = re.compile(r'(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key):[^\r\n]*')
_VALUES = re.compile(r'''(?i)((?:password|passwd|secret|access_token|refresh_token|api_key|token)["']?\s*[:=]\s*["']?)[^"'\s,;}{]+''')

def redact(text):
    def clean(value,depth=0):
        if depth>64:raise ValueError("nested output exceeds analysis depth")
        if isinstance(value,dict):return {key:('[REDACTED]' if re.search(r'(?i)^(authorization|proxy[-_]authorization|cookie|set[-_]cookie|x[-_]api[-_]key|password|passwd|secret|access[-_]token|refresh[-_]token|api[-_]key|token)$',key) else clean(item,depth+1)) for key,item in value.items()}
        if isinstance(value,list):return [clean(item,depth+1) for item in value]
        if isinstance(value,str):return _VALUES.sub(r'\1[REDACTED]',_HEADERS.sub(r'\1: [REDACTED]',value))
        return value
    lines=[]
    for line in text.splitlines(keepends=True):
        try:
            parsed=json.loads(line)
            lines.append(json.dumps(clean(parsed))+('\n' if line.endswith('\n') else ''))
        except (ValueError,TypeError,RecursionError):lines.append(line)
    text=''.join(lines)
    text=re.sub(r'(?i)("(?:authorization|proxy[-_]authorization|cookie|set[-_]cookie|x[-_]api[-_]key)"\s*:\s*)"(?:\\.|[^"\\])*"',r'\1"[REDACTED]"',text)
    return _VALUES.sub(r'\1[REDACTED]', _HEADERS.sub(r'\1: [REDACTED]',text))

def protected(path):
    if str(path)==str(artifacts.HTTPX):
        artifacts.content(path);return
    for part in [Path(path).resolve(strict=True), Path(path).resolve().parent]:
        s=part.stat()
        if s.st_uid != Path('/usr').stat().st_uid or s.st_uid == os.geteuid() or s.st_mode & 0o022 or os.access(part,os.W_OK):
            raise ValueError('executable must be protected system code')

def run(argv, stop, timeout=5, output_limit=16384, progress=None, guard=None, trusted_env=None, on_started=None):
    if os.geteuid()==0:raise ValueError('root execution forbidden')
    protected(argv[0])
    protected('/usr/bin/setpriv')
    guarded=False
    if argv[0]=='/usr/bin/subfinder':
        import netguard
        if '-proxy' not in argv or not netguard.supported():raise ValueError('Subfinder requires enforced network isolation and an approved local mediator')
        from urllib.parse import urlsplit
        proxy=urlsplit(argv[argv.index('-proxy')+1])
        if proxy.scheme!='http' or proxy.hostname!='127.0.0.1' or not proxy.port:raise ValueError('invalid local mediator')
        protected('/usr/bin/python3')
        argv=['/usr/bin/python3',str(Path(__file__).with_name('netguard.py')),str(proxy.port),'--',*argv];guarded=True
    if argv[0]=='/usr/bin/whatweb':
        protected('/usr/bin/prlimit')
        argv=['/usr/bin/prlimit','--as=268435456','--cpu=10','--',*argv]
    start=time.monotonic();output=[bytearray(),bytearray()];reason='';updated=0
    with content_discovery.inputs(argv) as (argv,input_descriptors), artifacts.executable(argv[0]) as (binary,descriptors), tempfile.TemporaryDirectory(prefix='hexb-lab-') as home, subprocess.Popen(['/usr/bin/setpriv','--no-new-privs','--',binary,*argv[1:]],pass_fds=(*descriptors,*input_descriptors),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/bin:/bin','LANG':'C','GOMAXPROCS':'2','GOMEMLIMIT':'192MiB','HOME':home,'XDG_CONFIG_HOME':home+'/config','XDG_CACHE_HOME':home+'/cache',**(trusted_env or {})},cwd='/',start_new_session=True) as proc:
        try:
            if on_started:
                import process_state
                on_started(process_state.receipt(proc.pid))
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ,0);sel.register(proc.stderr,selectors.EVENT_READ,1)
                while sel.get_map():
                    if stop.is_set():reason='cancelled';break
                    if time.monotonic()-start>timeout:reason='timeout';break
                    if guard:
                        reason=guard() or ''
                        if reason:break
                    for key,_ in sel.select(.05):
                        chunk=os.read(key.fileobj.fileno(),4096)
                        if not chunk:sel.unregister(key.fileobj)
                        else:
                            left=output_limit-len(output[key.data]);output[key.data].extend(chunk[:left])
                            if len(chunk)>left:reason='output limit exceeded';break
                    if progress and time.monotonic()-updated>.25:
                        progress(redact(output[0].decode(errors='replace')),redact(output[1].decode(errors='replace')));updated=time.monotonic()
                    if reason:break
                # EOF means the streams closed, not that the process exited.
                # Wait within the same deadline instead of killing a healthy
                # process during the short close-to-exit scheduling window.
                while not reason and proc.poll() is None:
                    if stop.is_set():reason='cancelled';break
                    if time.monotonic()-start>timeout:reason='timeout';break
                    if guard:
                        reason=guard() or ''
                        if reason:break
                    try:proc.wait(timeout=.02)
                    except subprocess.TimeoutExpired:pass
        finally:
            if reason or proc.poll() is None:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            proc.wait(timeout=2)
    return {'terminationReason':reason or 'process_exit','terminationSignal':-proc.returncode if proc.returncode<0 else None,'terminationOrigin':'runner_policy' if reason else ('unattributed' if proc.returncode<0 else 'process_exit'),'networkPolicy':{'enforced':guarded,'udpAllowed':False,'directProviderConnectionsAllowed':False} if guarded else None,'stdout':redact(output[0].decode(errors='replace')),'stderr':redact(output[1].decode(errors='replace'))+ ('\n'+reason if reason else ''),'exitCode':proc.returncode,'durationMs':int((time.monotonic()-start)*1000),'executionLocation':'kali-host','effectiveUid':os.geteuid(),'status':reason or ('complete' if proc.returncode==0 else 'failed')}
