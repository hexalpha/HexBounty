"""Reviewed adapters. Code registration is deployment-only, never an RPC capability."""
import functools
import time
import artifacts
from pathlib import Path

# Inventory and supported execution remain separate; each adapter owns its argv.
DESCRIPTORS={
 'lab_feroxbuster':{'path':'/usr/bin/feroxbuster','category':'content-discovery','version':['--version']},
 'lab_ffuf':{'path':'/usr/bin/ffuf','category':'content-discovery','version':['-V']},
 'lab_naabu':{'path':'/usr/bin/naabu','category':'port-discovery','version':['-version']},
 'lab_whatweb':{'path':'/usr/bin/whatweb','category':'http-enumeration','version':['--version']},
 'lab_dig':{'path':'/usr/bin/dig','category':'dns','version':['-v']},
 'lab_whois':{'path':'/usr/bin/whois','category':'registration','version':['--version']},
 'lab_httpx':{'path':str(artifacts.HTTPX) if artifacts.HTTPX.exists() else '/usr/bin/httpx','category':'http','version':['-version']},
 'lab_subfinder':{'path':'/usr/bin/subfinder','category':'passive-discovery','version':['-version']},
}

def build(tool,scope,args,workspace=None):
    ip=scope['targetIp'];binary=DESCRIPTORS[tool]['path']
    if tool=='lab_subfinder':
        if set(args)!={'tool'} or not scope.get('targetDomain'):raise ValueError('passive discovery requires an explicitly approved domain and no caller flags')
        # Third-party passive service access must be included in the declaration.
        if scope.get('passiveSourcesConfirmed')is not True:raise ValueError('separate passive-source permission is required')
        if not scope.get('passiveProxyPort'):raise ValueError('passive discovery requires an approved local source mediator; direct provider access is disabled')
        argv=[binary,'-d',scope['targetDomain'],'-s','crtsh','-silent','-json','-duc','-rl','1','-timeout','5','-max-time','1','-rsr','65536','-mr','20']
        if scope.get('passiveProxyPort'):argv+=['-proxy','http://127.0.0.1:'+str(scope['passiveProxyPort'])]
        return argv
    if tool=='lab_naabu':
        ports=args.get('ports',scope['ports'])
        if (set(args)-{'tool','ports'} or not isinstance(ports,list) or not 1<=len(ports)<=8
                or any(type(port)is not int or port not in scope['ports'] for port in ports) or len(set(ports))!=len(ports)):
            raise ValueError('Naabu requires one to eight exact approved ports without caller flags')
        return [binary,'-host',ip,'-p',','.join(map(str,sorted(ports))),'-s','c','-rate','2','-c','1',
                '-retries','1','-timeout','1000','-warm-up-time','0','-Pn','-no-stdin','-duc','-silent','-json']
    port=args.get('port',scope['ports'][0])
    if type(port)is not int or port not in scope['ports']:raise ValueError('adapter port outside operator scope')
    if tool in ['lab_ffuf','lab_feroxbuster']:
        if set(args)-{'tool','port','scheme'} or args.get('scheme','http')!='http' or workspace is None:
            raise ValueError('FFUF requires approved HTTP paths, port and a managed input workspace')
        paths=scope.get('paths',[])
        if scope.get('webConfig'):
            import web_scope
            from urllib.parse import urlsplit
            host=urlsplit(scope['webConfig']['url']).hostname
            for path in paths:
                web_scope.in_scope(f'http://{host}:{port}{path}',scope['webConfig'])
        import content_discovery
        if tool=='lab_feroxbuster':
            if '/' not in paths or len(set(paths))<2:raise ValueError('Feroxbuster requires root approval for its initial connectivity check')
            source=content_discovery.wordlist(workspace,[path for path in paths if path!='/'])
            argv=[binary,'-u',f'http://{ip}:{port}/','-w',source,'--threads','1','--scan-limit','1',
                  '--rate-limit','1','--timeout','3','--time-limit','20s','--no-recursion','--dont-extract-links',
                  '--dont-filter','--no-state','--silent','--json']
            if scope.get('targetDomain'):argv+=['-H','Host: '+scope['targetDomain']]
            return argv
        source=content_discovery.wordlist(workspace,paths)
        argv=[binary,'-w',source,'-u',f'http://{ip}:{port}FUZZ','-X','GET','-t','1','-rate','1',
              '-timeout','3','-maxtime','20','-noninteractive','-s','-json','-mc','all','-ignore-body','-scrapers','none']
        if scope.get('targetDomain'):argv+=['-H','Host: '+scope['targetDomain']]
        return argv
    if tool=='lab_dig':
        if set(args)-{'tool','port'}:raise ValueError('DNS adapter accepts only one approved server port')
        argv=[binary,'@'+ip,'-p',str(port),'+tcp','+time=3','+tries=1','+norecurse']
        return argv+[scope['targetDomain'],'A'] if scope.get('targetDomain') else argv+['-x',ip]
    if tool=='lab_whois':
        if set(args)-{'tool','port'}:raise ValueError('WHOIS adapter accepts only one approved server port')
        return [binary,'--no-recursion','-h',ip,'-p',str(port),ip]
    if tool=='lab_whatweb':
        if set(args)-{'tool','port','scheme'} or args.get('scheme','http')!='http' or '/' not in scope.get('paths',[]):
            raise ValueError('WhatWeb requires exact approved root path and port without caller flags')
        argv=[binary,'--aggression=1','--plugins=HTTPServer','--follow-redirect=never','--max-redirects=0',
              '--max-threads=1','--wait=1','--open-timeout=3','--read-timeout=5','--no-cookies',
              '--colour=never','--quiet','--log-json=-']
        if scope.get('targetDomain'):argv+=['--header=Host: '+scope['targetDomain']]
        return argv+[f'http://{ip}:{port}/']
    if tool=='lab_httpx':
        if '/' not in scope.get('paths',['/']):raise ValueError('HTTPx requires root path approval')
        if set(args)-{'tool','port','scheme'} or args.get('scheme','http')!='http':raise ValueError('HTTPx is HTTP-only; use verified Curl for TLS checks')
        if not available(tool):raise ValueError('ProjectDiscovery HTTPx unavailable or invalid')
        argv=[binary,'-u',f'http://{ip}:{port}/','-json','-silent','-no-stdin','-duc','-nfs','-t','1','-rl','1','-retries','0','-timeout','5','-sc','-server','-td','-rstr','16384','-rsts','4096','-allow',ip+'/32']
        if scope.get('targetDomain'):argv+=['-H','Host: '+scope['targetDomain']]
        return argv
    raise ValueError('unregistered reviewed adapter')


def available(tool):
    return _available(tool,int(time.monotonic()/60))

@functools.lru_cache(maxsize=32)
def _available(tool,bucket):
    if tool=='lab_subfinder':
        import netguard
        return netguard.supported()
    if tool not in ['lab_httpx','lab_whatweb']:return True
    import execution
    import threading
    try:
        result=execution.run([DESCRIPTORS[tool]['path'],*DESCRIPTORS[tool]['version']],threading.Event(),timeout=3,output_limit=2048)
        marker='projectdiscovery' if tool=='lab_httpx' else 'whatweb'
        return result['exitCode']==0 and marker in (result['stdout']+result['stderr']).lower()
    except (OSError,ValueError):return False
