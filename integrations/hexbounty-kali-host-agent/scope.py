"""Operator declarations and exact, repeatedly resolved target scope. No ownership probes."""
import ipaddress
import re
import socket
import time
import subprocess
import ssl

KINDS={'LOCAL_LAB','OWNED_REMOTE_LAB','AUTHORIZED_BUG_BOUNTY','PRIVATE_ASSESSMENT'}
METHODS={'lab_zap','lab_privileged','lab_sqlmap','lab_cli','lab_feroxbuster','lab_ffuf','lab_nmap','lab_naabu','lab_curl','lab_openssl','lab_nuclei','lab_dig','lab_whois','lab_whatweb','lab_httpx','lab_subfinder','lab_web','lab_browser','lab_replay','lab_train'}

def address(value,local=False):
    ip=ipaddress.ip_address(value)
    if ip.version!=4 or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:raise ValueError('unsupported target address')
    if local:
        if not ip.is_loopback:raise ValueError('LOCAL_LAB requires an owned loopback fixture')
    elif ip.is_loopback:raise ValueError('remote scope cannot use loopback')
    return str(ip)

def domain(value):
    if not isinstance(value,str) or len(value)>253:raise ValueError('invalid exact domain')
    name=value.lower()
    if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',name):raise ValueError('one exact domain without wildcards, URLs or paths required')
    return name

def resolved_addresses(name):
    import queue
    import threading
    result=queue.Queue(maxsize=1)
    def lookup():
        try:result.put(sorted({str(ipaddress.ip_address(row[4][0])) for row in socket.getaddrinfo(name,None,proto=socket.IPPROTO_TCP)}))
        except (OSError,ValueError):result.put(None)
    threading.Thread(target=lookup,daemon=True).start()
    try:addresses=result.get(timeout=3)
    except queue.Empty:raise ValueError('authorized domain DNS unavailable')from None
    if not addresses or len(addresses)>32:raise ValueError('authorized domain DNS unavailable')
    return addresses


def resolve_target(name,kind,exclusions):
    name=domain(name)
    if kind not in KINDS or not isinstance(exclusions,list) or len(exclusions)>256 or any(not isinstance(x,str)or len(x)>253 for x in exclusions):
        raise ValueError('invalid target resolution policy')
    addresses=resolved_addresses(name)
    networks=[]
    for value in exclusions:
        try:networks.append(ipaddress.ip_network(value,strict=False))
        except ValueError:continue
    candidates=[]
    for value in addresses:
        ip=ipaddress.ip_address(value)
        if ip.version!=4 or any(ip in network for network in networks):continue
        try:candidates.append(address(value,kind=='LOCAL_LAB'))
        except ValueError:continue
    if not candidates:raise ValueError('no permitted IPv4 address for authorized domain')
    return {'domain':name,'targetIp':sorted(candidates,key=lambda x:int(ipaddress.ip_address(x)))[0],'dnsAddresses':addresses}


def pinned(name,ip,dns_port=None,dns_addresses=None):
    if dns_port is not None:
        answers=[]
        for kind in ['A','AAAA']:
            from execution import protected
            protected('/usr/bin/dig')
            result=subprocess.run(['/usr/bin/dig','@127.0.0.1','-p',str(dns_port),'+tcp','+short','+time=1','+tries=1','+norecurse',name,kind],capture_output=True,timeout=2,env={'PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL)
            if result.returncode:raise ValueError('controlled DNS unavailable')
            answers.extend(result.stdout.decode(errors='replace').split())
        if set(answers)!={ip}:raise ValueError('controlled DNS changed beyond the exact approved IPv4')
        return
    addresses=set(resolved_addresses(name))
    if dns_addresses is not None:
        if (not isinstance(dns_addresses,list) or not 1<=len(dns_addresses)<=32
                or any(not isinstance(value,str)for value in dns_addresses)):
            raise ValueError('invalid approved DNS snapshot')
        try:expected={str(ipaddress.ip_address(value))for value in dns_addresses}
        except ValueError:raise ValueError('invalid approved DNS snapshot')from None
        if ip not in expected or addresses!=expected:raise ValueError('authorized DNS binding changed; refresh task scope')
    elif addresses!={ip}:raise ValueError('DNS changed or resolves beyond the single approved IPv4')


def valid_path(path):
    return isinstance(path,str) and len(path)<=200 and bool(re.fullmatch(r'/[A-Za-z0-9_./~-]*',path)) and '//' not in path and all(part not in ['.','..'] for part in path.split('/'))

def validate(args):
    if type(args.get('requireReconnaissanceReport',False)) is not bool:
        raise ValueError('reconnaissance report requirement must be boolean')
    if args.get('requireReconnaissanceReport') and ('lab_subfinder' not in args.get('methods',[]) or args.get('passiveSourcesConfirmed')is not True):
        raise ValueError('reconnaissance checkpoint requires permitted passive discovery and source consent')
    kind=args['platform']
    if kind not in KINDS:raise ValueError('unsupported assessment type')
    required={'declaration','providerRulesConfirmed','startsAt','methods','paths','maxOperations','targetDomain'}
    if not required<=set(args):raise ValueError('operator declaration, window, methods, paths and limits required')
    declaration=args['declaration']
    if not isinstance(declaration,str) or not 12<=len(declaration)<=1000 or re.search(r'(?i)(password|secret|token|cookie|[\r\n])',declaration):raise ValueError('provide an authorization declaration without credentials')
    if args['providerRulesConfirmed']is not True:raise ValueError('operator must confirm provider requirements are satisfied')
    if type(args['startsAt'])not in (int,float) or not args['startsAt']<=time.time()<args['expiresAt']:raise ValueError('assessment testing window is not active')
    if not isinstance(args['methods'],list) or not args['methods'] or any(not isinstance(x,str) or x not in METHODS for x in args['methods']) or len(set(args['methods']))!=len(args['methods']):raise ValueError('unsupported permitted testing methods')
    if not isinstance(args['paths'],list) or not 1<=len(args['paths'])<=8 or any(not valid_path(path) for path in args['paths']) or len(set(args['paths']))!=len(args['paths']):raise ValueError('one to eight exact reviewed paths required')
    if type(args['maxOperations'])is not int or not 1<=args['maxOperations']<=16:raise ValueError('operation limit must be between one and sixteen')
    ip=address(args['targetIp'],kind=='LOCAL_LAB')
    for value in args.get('excludedAssets',[]):
        try:network=ipaddress.ip_network(value,strict=False)
        except ValueError:continue
        if ipaddress.ip_address(ip)in network:raise ValueError('target address is excluded by operator scope')
    name=args['targetDomain']
    if not isinstance(name,str):raise ValueError('target domain must be an exact name or empty string')
    if name:
        domain(name)
        dns_port=args.get('dnsPort')
        if kind=='LOCAL_LAB' and not args.get('dnsAddresses') and (not name.endswith('.test') or type(dns_port)is not int or dns_port not in args['ports'] or 'lab_dig' not in args['methods']):raise ValueError('local domains require .test, an approved controlled DNS port and DNS method')
        pinned(name,ip,dns_port,args.get('dnsAddresses'))
    if args.get('dnsPort')is not None and (kind!='LOCAL_LAB' or not name or type(args['dnsPort'])is not int or args['dnsPort'] not in args['ports']):raise ValueError('custom DNS is restricted to declared local test fixtures')
    if args.get('tlsCaPem'):
        pem=args['tlsCaPem']
        if not isinstance(pem,str) or len(pem)>8192 or pem.count('BEGIN CERTIFICATE')!=1 or 'PRIVATE KEY' in pem:raise ValueError('one public CA certificate required')
        try:ssl.create_default_context().load_verify_locations(cadata=pem)
        except (ValueError,ssl.SSLError):raise ValueError('invalid public CA certificate')from None
    if args.get('passiveProxyPort')is not None and (kind!='LOCAL_LAB' or not name.endswith('.test') or type(args['passiveProxyPort'])is not int or args['passiveProxyPort'] not in args['ports'] or not args.get('tlsCaPem') or args.get('passiveSourcesConfirmed')is not True):raise ValueError('local passive fixture requires approved proxy port, public CA and consent')
    defaults=args.get('toolDefaults',{})
    if not isinstance(defaults,dict) or any(tool not in args['methods'] for tool in defaults):raise ValueError('planning presets must use permitted methods')
    supported={'lab_zap':set(),'lab_privileged':{'approvalId'},'lab_sqlmap':{'port','path','parameter'},'lab_cli':{'profileId'},'lab_curl':{'port','scheme','path','mode'},'lab_openssl':{'port'},'lab_dig':{'port'},'lab_feroxbuster':{'port','scheme'},'lab_ffuf':{'port','scheme'},'lab_whatweb':{'port','scheme'},'lab_httpx':{'port','scheme'},'lab_nuclei':{'port','scheme','templateId'},'lab_subfinder':set(),'lab_naabu':{'ports'},'lab_nmap':{'ports'},'lab_whois':{'port'},'lab_web':set(),'lab_browser':set(),'lab_replay':set(),'lab_train':set()}
    for tool,preset in defaults.items():
        if not isinstance(preset,dict) or set(preset)-supported[tool]:raise ValueError('unsupported planning preset parameters')
        if 'port' in preset and (type(preset['port'])is not int or preset['port'] not in args['ports']):raise ValueError('preset port outside scope')
        if 'ports' in preset and (not isinstance(preset['ports'],list) or not preset['ports'] or any(type(port)is not int or port not in args['ports'] for port in preset['ports'])):raise ValueError('preset ports outside scope')
        if 'path' in preset and preset['path'] not in args['paths']:raise ValueError('preset path outside scope')
        if 'scheme' in preset and preset['scheme'] not in ['http','https']:raise ValueError('unsupported preset scheme')
        if tool in ['lab_feroxbuster','lab_ffuf','lab_httpx','lab_whatweb','lab_nuclei'] and preset.get('scheme','http')!='http':raise ValueError('adapter preset is HTTP-only')
        if 'mode' in preset and preset['mode'] not in ['headers','response']:raise ValueError('unsupported preset mode')
        if 'templateId' in preset and preset['templateId']!='http-observation-v1':raise ValueError('unreviewed template preset')
    if 'lab_privileged'in args['methods']and(kind!='LOCAL_LAB'or ip!='127.0.0.1'):raise ValueError('privileged diagnostic is restricted to owned exact 127.0.0.1')
    if 'approvalId'in defaults.get('lab_privileged',{})and not re.fullmatch('[a-f0-9]{32}',defaults['lab_privileged']['approvalId']):raise ValueError('invalid approved capability reference')
    interface=args['vpnInterface']
    if not isinstance(interface,str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,14}',interface):raise ValueError('one exact approved network interface required')
    if (kind=='LOCAL_LAB')!=(interface=='lo'):raise ValueError('loopback interface is restricted to LOCAL_LAB')
    return ip
