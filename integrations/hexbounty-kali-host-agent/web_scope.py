"""Exact-origin website authorization; observations cannot expand scope."""
import ipaddress
import re
from urllib.parse import urlsplit,urlunsplit,unquote,urljoin,parse_qsl

RESTRICTED=('portswigger.net','tryhackme.com','hackthebox.com','hackthebox.eu')
TOOLS={'lab_zap','lab_web','lab_browser','lab_replay','lab_train'}
TESTS={
 'xss':{'category':'Cross-site scripting','method':'Passive reflection/form indicators; harmless DOM marker verification only in reviewed owned local training','verification':'analyst_or_reviewed_local_objective'},
 'sqli':{'category':'SQL injection indicators','method':'Error-pattern observation only; no extraction or timing payload','verification':'analyst_required'},
 'idor':{'category':'Access control / IDOR','method':'Parameter inventory; two-account tests need operator accounts; reviewed owned-training controls only','verification':'positive_and_negative_controls'},
 'session':{'category':'Authentication/session','method':'Cookie flags, login forms, cache metadata; no credential guessing','verification':'analyst_required'},
 'csrf':{'category':'CSRF','method':'Form token indicators only; no state-changing submission','verification':'analyst_required'},
 'misconfiguration':{'category':'Security configuration','method':'Headers, TLS and documented metadata','verification':'observed_configuration'},
 'redirect':{'category':'Unsafe redirects','method':'Inspect Location; redirects are never followed','verification':'analyst_required'},
 'ssrf':{'category':'Server-side request behavior','method':'URL-parameter inventory only; no callbacks or internal target requests','verification':'inconclusive_without_authorized_controls'},
 'api_auth':{'category':'API authorization','method':'OpenAPI/security declarations and operator-imported metadata; no unrelated-account access','verification':'analyst_required'},
 'exposure':{'category':'Information exposure','method':'Bounded approved responses; no secret-file enumeration','verification':'analyst_required'},
 'known':{'category':'Known vulnerability indicators','method':'Technology/version indicators; existing reviewed Nuclei checks','verification':'unverified_until_supported_by_evidence'},
}

def normalize(value):
    if not isinstance(value,str) or not 1<=len(value)<=2048 or any(ord(c)<33 for c in value) or '\\' in value:raise ValueError('one HTTP(S) URL without whitespace required')
    p=urlsplit(value)
    if p.scheme not in ['http','https'] or not p.hostname or p.username is not None or p.password is not None or p.fragment:raise ValueError('URL credentials, fragments and non-HTTP schemes are forbidden')
    host=p.hostname.lower()
    if any(host==name or host.endswith('.'+name) for name in RESTRICTED):raise ValueError('restricted platform automation is disabled; use manual educational guidance')
    try:
        ip=ipaddress.ip_address(host)
        if ip.version!=4 or ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.is_reserved:raise ValueError('unsupported website address')
    except ValueError:
        if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',host):raise ValueError('exact ASCII hostname or IPv4 required')
    try:port=p.port or (443 if p.scheme=='https' else 80)
    except ValueError:raise ValueError('invalid website port')from None
    if not 1<=port<=65535:raise ValueError('invalid website port')
    if any(re.search(r'(?i)(password|secret|token|session|authorization|cookie|api.?key|^code$)',key) for key,_ in parse_qsl(p.query)):raise ValueError('sensitive URL query fields rejected; use private session input')
    path=p.path or '/'
    decoded=path
    for _ in range(3):decoded=unquote(decoded)
    if '\\' in decoded or '//' in decoded or any(part in ['.','..'] for part in decoded.split('/')) or any(ord(c)<32 for c in decoded):raise ValueError('ambiguous path rejected')
    netloc=host+(':'+str(port) if port!=(443 if p.scheme=='https' else 80) else '')
    return urlunsplit((p.scheme,netloc,path,p.query,''))

def origin(value):
    p=urlsplit(normalize(value));return p.scheme,p.hostname,p.port or (443 if p.scheme=='https' else 80)

def in_scope(value,config):
    url=normalize(value)
    if origin(url)!=origin(config['url']):raise ValueError('website request outside the exact authorized origin')
    path=unquote(urlsplit(url).path)
    if not any(path==prefix or (prefix!='/' and prefix.endswith('/') and path.startswith(prefix)) for prefix in config['pathPrefixes']):raise ValueError('website path outside authorized paths')
    return url

def validate(config,scope):
    if not isinstance(config,dict) or set(config)-{'url','pathPrefixes','maxRequests','maxPages','captureScreenshot','workflow','challengeId','difficulty','objective','browser','labOptions'}:raise ValueError('unsupported website configuration')
    url=normalize(config.get('url'));p=urlsplit(url);_,host,port=origin(url)
    if host not in [scope['targetIp'],scope.get('targetDomain')] or port not in scope['ports']:raise ValueError('website differs from operator target/port')
    prefixes=config.get('pathPrefixes',['/'])
    if not isinstance(prefixes,list) or not 1<=len(prefixes)<=8 or any(not isinstance(x,str) or not x.startswith('/') or len(x)>200 or normalize(origin_url(url)+x)!=origin_url(url)+x for x in prefixes):raise ValueError('one to eight canonical exact paths or directory prefixes required')
    if type(config.get('maxRequests'))is not int or not 1<=config['maxRequests']<=(80 if (config.get('browser')or{}).get('enabled')else 40) or type(config.get('maxPages'))is not int or not 1<=config['maxPages']<=8:raise ValueError('website budgets require 1–40 requests (80 with interactive authorization) and 1–8 pages')
    if type(config.get('captureScreenshot',False))is not bool or config.get('workflow') not in ['ASSESSMENT','TRAINING']:raise ValueError('invalid website workflow')
    if config.get('difficulty','beginner') not in ['beginner','intermediate','advanced']:raise ValueError('invalid training difficulty')
    if not isinstance(config.get('objective',''),str) or len(config.get('objective',''))>500:raise ValueError('bounded operator objective required')
    if config['workflow']=='TRAINING':
        import lab_catalogue
        if scope['platform']!='LOCAL_LAB':raise ValueError('active lab verification requires initially authorized owned local lab scope')
        lab_catalogue.validate(config)
    import browser_actions
    browser_actions.validate(config.get('browser'),config)
    if scope['platform']!='LOCAL_LAB' or config['workflow']!='TRAINING':
        for action in (config.get('browser')or{}).get('actions',[]):
            text=unquote(action.get('url','')+action.get('value',''))
            if '<'in text or re.search(r'(?i)javascript:',text):raise ValueError('active HTML/script probes require an owned local training scope')
    if (config.get('browser')or{}).get('postRequests')and scope['platform']!='LOCAL_LAB':raise ValueError('POST tests require an owned local lab')
    in_scope(url,config)
    return {**config,'url':url,'pathPrefixes':prefixes}

def origin_url(url):
    p=urlsplit(normalize(url));return p.scheme+'://'+p.netloc


def safe_request(url):
    p=urlsplit(url)
    text=unquote(p.path+'?'+p.query).lower()
    if re.search(r'(logout|delete|remove|purchase|checkout|unsubscribe|reset|destroy|transfer|payment|execute|install|action=(?:save|update|submit))',text):raise ValueError('action-looking GET replay/crawling is disabled; no state-changing requests are permitted')
    return url
