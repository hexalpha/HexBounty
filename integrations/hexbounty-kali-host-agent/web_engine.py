"""Bounded HTTP inspection, sanitized imports and reviewed owned-training controls."""
from contextlib import contextmanager
import base64
import hashlib
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import time
import uuid
from urllib.parse import urlsplit,urljoin,urlunsplit,parse_qsl,urlencode
import execution
import scope as target_scope
import web_scope

MAX_BODY=49152
SAFE_HEADERS={'content-type','server','x-powered-by','content-security-policy','strict-transport-security','x-content-type-options','x-frame-options','referrer-policy','cache-control','access-control-allow-origin'}

def digest(value):return hashlib.sha256(value if isinstance(value,bytes) else value.encode()).hexdigest()
def public_url(value):
    p=urlsplit(value)
    if p.scheme not in ['http','https'] or not p.hostname:return '[unsupported URL redacted]'
    try:netloc=p.hostname+(':'+str(p.port) if p.port else '')
    except ValueError:return '[invalid URL redacted]'
    return urlunsplit((p.scheme,netloc,p.path,urlencode([(key,'[REDACTED]') for key,_ in parse_qsl(p.query,keep_blank_values=True)]),''))

def sanitize_import(value,config):
    if not isinstance(value,dict):raise ValueError('HAR or sanitized request object required')
    entries=value.get('log',{}).get('entries') if isinstance(value.get('log'),dict) else None
    if entries is None:entries=[{'request':item} for item in value.get('requests',[])]
    if not isinstance(entries,list) or not 1<=len(entries)<=16:raise ValueError('import supports one to sixteen GET/HEAD requests')
    result=[];seen=set()
    for entry in entries:
        request=entry.get('request',{});method=request.get('method','GET')
        if method not in ['GET','HEAD'] or request.get('postData') or request.get('body'):raise ValueError('state-changing/body-bearing request replay is disabled')
        url=web_scope.safe_request(web_scope.in_scope(request.get('url'),config))
        if any(re.search(r'(?i)(password|secret|token|session|authorization|cookie|api.?key|code)',key) for key,_ in parse_qsl(urlsplit(url).query)):raise ValueError('credentials in query strings cannot be imported; use the separate private session input')
        if (method,url) in seen:continue
        seen.add((method,url));result.append({'method':method,'url':url})
    return result

class Document(HTMLParser):
    def __init__(self,url):
        super().__init__(convert_charrefs=True);self.url=url;self.links=[];self.scripts=[];self.forms=[];self.current=None;self.text=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag in ['a','link'] and a.get('href') and len(self.links)<64:self.links.append(urljoin(self.url,a['href']))
        if tag=='script' and a.get('src') and len(self.scripts)<8:self.scripts.append(urljoin(self.url,a['src']))
        if tag=='form' and len(self.forms)<8:self.current={'action':urljoin(self.url,(a.get('action')or self.url)[:2048]),'method':a.get('method','GET').upper(),'parameters':[]};self.forms.append(self.current)
        if tag in ['input','select','textarea'] and self.current is not None and a.get('name') and len(self.current['parameters'])<16:self.current['parameters'].append({'name':a['name'][:80],'type':a.get('type',tag)[:30]})
    def handle_endtag(self,tag):
        if tag=='form' and len(self.forms)<8:self.current=None
    def handle_data(self,data):
        if sum(map(len,self.text))<8192:self.text.append(data[:512])

class PinnedTLS(http.client.HTTPSConnection):
    def __init__(self,ip,hostname,port,context):super().__init__(hostname,port,timeout=3,context=context);self.ip=ip
    def connect(self):
        sock=socket.create_connection((self.ip,self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:sock.close();raise

def automation_protected(body):
    return bool(re.search(r'(?i)(g-recaptcha|h-captcha|cf-chl-|recaptcha/api\.js|verify you are human|automated access denied)',body))

class Client:
    def __init__(self,registry,scope_id):
        self.registry=Path(registry);self.scope_id=scope_id;self.requests=[];self.started=time.monotonic();self.bytes=0;self.scope=None;self.config=None;self.cookie_jar={}
        self.refresh()
    @contextmanager
    def db(self):
        db=sqlite3.connect(self.registry,timeout=3)
        try:
            with db:yield db
        finally:db.close()
    def refresh(self):
        with self.db() as db:
            row=db.execute('SELECT s.key,s.body FROM scopes s JOIN bindings b ON s.id=b.scope_id WHERE s.id=?',(self.scope_id,)).fetchone()
            if not row:raise ValueError('website authority replaced or unavailable')
            scope=json.loads(row[1]);authority=db.execute('SELECT body FROM automation WHERE key=?',(row[0],)).fetchone()
            if authority and json.loads(authority[0]).get('status') in ['cancelled','failed']:raise ValueError('website authority cancelled')
        if scope['expiresAt']<=time.time():raise ValueError('website authorization expired')
        target_scope.validate(scope);self.scope={**scope,'scopeId':self.scope_id};self.config=scope['webConfig'];return scope
    def claim(self,url,method,body=None,content_type=None):
        self.refresh();url=web_scope.safe_request(web_scope.in_scope(url,self.config))
        if method not in ['GET','HEAD']:
            import browser_actions
            if method!='POST':raise ValueError('unsupported website request method')
            browser_actions.approved_post(url,body,content_type,self.scope)
        if time.monotonic()-self.started>(55 if self.config.get('browser',{}).get('enabled') else 18):raise ValueError('website task time budget exhausted')
        while True:
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT used,next_at FROM web_budget WHERE scope_id=?',(self.scope_id,)).fetchone()
                reserve=1 if getattr(self,'browser_session',False)and self.config.get('challengeId')in ['juice-scoreboard-v1','webgoat-lesson-v1']else 0
                if not row or row[0]>=self.config['maxRequests']-reserve:raise ValueError('shared website request budget exhausted')
                wait=row[1]-time.time()
                if wait<=0:
                    db.execute('UPDATE web_budget SET used=used+1,next_at=? WHERE scope_id=?',(time.time()+.26,self.scope_id));break
            if wait>1:raise ValueError('invalid website rate state')
            time.sleep(min(wait,.1));self.refresh()
        return url
    def fetch(self,url,method='GET',body=None,content_type=None,browser_headers=None):
        url=self.claim(url,method,body,content_type);p=urlsplit(url);port=p.port or (443 if p.scheme=='https' else 80)
        headers={'Host':p.netloc,'User-Agent':'HexBounty/9.0 (operator-authorized bounded assessment)','Accept':'text/html,application/json,text/plain;q=0.8','Accept-Encoding':'identity'}
        with self.db() as db:session=db.execute('SELECT headers FROM web_inputs WHERE scope_id=?',(self.scope_id,)).fetchone()
        if session:headers.update(json.loads(session[0]))
        if self.cookie_jar and 'Cookie'not in headers:headers['Cookie']='; '.join(k+'='+v for k,v in self.cookie_jar.items())
        context=ssl.create_default_context(cafile=self.scope.get('tlsCaPath'))
        connection=PinnedTLS(self.scope['targetIp'],p.hostname,port,context) if p.scheme=='https' else http.client.HTTPConnection(self.scope['targetIp'],port,timeout=3)
        if browser_headers:headers.update(browser_headers)
        if method=='POST':headers['Content-Type']=content_type
        started=time.monotonic();record={'id':'http:'+uuid.uuid4().hex,'url':public_url(url),'method':method,'requestHeaders':{'User-Agent':headers['User-Agent'],'Authorization':'[REDACTED]' if 'Authorization' in headers else 'not supplied','Cookie':'[REDACTED]' if 'Cookie'in headers else 'not supplied'},'startedAt':time.time()}
        if body is not None:record['requestBodySha256']=digest(body)
        try:
            connection.request(method,(p.path or '/')+('?'+p.query if p.query else ''),body=body.encode()if body is not None else None,headers=headers);response=connection.getresponse();limit=2097152 if self.config.get('browser',{}).get('enabled') else 1048576 if self.config.get('challengeId') in ['juice-scoreboard-v1','webgoat-lesson-v1'] else MAX_BODY
            raw=response.read(limit+1)
            if len(raw)>limit:raw=raw[:limit];record['truncated']=True
            self.last_raw=raw;self.bytes+=len(raw)
            if self.bytes>(8388608 if self.config.get('browser',{}).get('enabled') else 2097152 if self.config.get('challengeId') in ['juice-scoreboard-v1','webgoat-lesson-v1'] else 196608):raise ValueError('website response-byte budget exhausted')
            all_headers=response.getheaders();safe={k.lower():execution.redact(v)[:300] for k,v in all_headers if k.lower() in SAFE_HEADERS}
            record.update(status=response.status,responseHeaders=safe,responseSha256=digest(raw),responseBytes=len(raw),durationMs=round((time.monotonic()-started)*1000),cookies=[])
            for key,value in all_headers:
                if key.lower()=='set-cookie':
                    cookie=SimpleCookie()
                    try:cookie.load(value)
                    except Exception:continue
                    for name,item in list(cookie.items())[:max(0,16-len(record['cookies']))]:
                        if len(self.cookie_jar)<16 and not item['domain'] and item['path'] in ['', '/'] and len(item.value)<=2048:self.cookie_jar[name]=item.value
                        record['cookies'].append({'name':name[:80],'secure':bool(item['secure']),'httpOnly':bool(item['httponly']),'sameSite':item['samesite'].lower() or None})
                if key.lower()=='location':
                    candidate=urljoin(url,value);self.last_location=candidate
                    try:web_scope.in_scope(candidate,self.config);disposition='in_scope_not_followed'
                    except ValueError:disposition='out_of_scope_blocked'
                    record['redirect']={'target':public_url(candidate),'disposition':disposition}
            body=raw.decode('utf-8',errors='replace');return record,body
        except (OSError,http.client.HTTPException,ssl.SSLError) as error:
            record.update(errorType=type(error).__name__,durationMs=round((time.monotonic()-started)*1000));return record,''
        finally:
            connection.close();self.requests.append(record)
            with self.db()as db:db.execute('INSERT OR IGNORE INTO web_requests VALUES(?,?,?,?)',(self.scope_id,record['id'],os.environ.get('HEXB_OPERATION_ID',''),json.dumps(record)))

class Engine:
    def __init__(self,registry,scope_id):self.client=Client(registry,scope_id);self.observations=[];self.findings=[];self.pages=[]
    def finding(self,category,endpoint,title,evidence,severity='info',confidence='medium',status='POTENTIAL',controls=None):
        fid='finding:'+digest(category+' '+endpoint+' '+title)
        item={'id':fid,'category':category,'endpoint':public_url(endpoint),'title':title,'parameters':sorted({k for k,_ in parse_qsl(urlsplit(endpoint).query)}),'sourceTool':'lab_web','evidence':evidence,'severitySuggestion':severity,'confidence':confidence,'verificationStatus':status,'businessImpact':'Potential impact depends on application context; no exploitability is inferred from this observation.','remediation':'Review the cited response and validate the application-specific security requirement.','controls':controls or [],'vulnerabilityAsserted':status=='VERIFIED'}
        if not any(old['id']==fid for old in self.findings):self.findings.append(item)
    def inspect(self,url,record,body):
        if 'errorType'in record:self.observations.append({'kind':'web_unreachable','endpoint':public_url(url),'errorType':record['errorType'],'verification':'observed'});return []
        self.observations.append({'kind':'web_http','endpoint':public_url(url),'status':record['status'],'evidenceId':record['id'],'verification':'observed'})
        headers=record['responseHeaders'];self.pages.append({'url':public_url(url),'status':record['status'],'technology':{k:v for k,v in headers.items() if k in ['server','x-powered-by']}})
        if record.get('redirect'):self.finding('redirect',url,'Redirect observed; target was not followed',[record['id']])
        if record['status']==200:
            for header in (['content-security-policy','referrer-policy'] if 'html' in headers.get('content-type','').lower() else [])+['x-content-type-options']:
                if header not in headers:self.finding('misconfiguration',url,'Security header not observed: '+header,[record['id']])
        for cookie in record['cookies']:
            if not cookie['httpOnly'] or not cookie['sameSite'] or url.startswith('https:') and not cookie['secure']:self.finding('session',url,'Cookie attributes need review: '+cookie['name'],[record['id']],'low')
        if re.search(r'(?i)(SQL syntax.*MySQL|unclosed quotation mark|SQLSTATE\[|sqlite3?\.(?:Operational|Database)Error)',body):self.finding('sqli',url,'Database error-pattern indicator; not injection proof',[record['id']],'low')
        if re.search(r'(?i)(?:api[_-]?key|access[_-]?token|password)\s*[:=]\s*["\'][^"\']{8,}',body):self.finding('exposure',url,'Possible sensitive value; value redacted, manual review required',[record['id']],'medium')
        content=headers.get('content-type','').lower();links=[]
        if 'html' in content:
            doc=Document(url)
            try:doc.feed(body)
            except Exception:return []
            forms=[]
            for form in doc.forms[:16]:
                names=[p['name'] for p in form['parameters']];forms.append({**form,'action':public_url(form['action'])})
                if form['method']!='GET' and not any(re.search(r'(?i)(csrf|xsrf|nonce|authenticity)',name) for name in names):self.finding('csrf',url,'State-changing form has no recognizable anti-CSRF field',[record['id']],'low','low')
                if any(p['type']=='password' for p in form['parameters']):self.observations.append({'kind':'web_login_form','endpoint':public_url(url),'method':form['method'],'verification':'observed; no credentials submitted'})
            self.observations.append({'kind':'web_forms','endpoint':public_url(url),'forms':forms,'verification':'observed'})
            for script in doc.scripts[:4]:
                try:links.append(web_scope.in_scope(script,self.client.config))
                except ValueError:pass
            for link in doc.links[:40]:
                try:
                    candidate=web_scope.in_scope(link,self.client.config)
                    # GET can still be state-changing: do not crawl action-looking links.
                    if re.search(r'(?i)(logout|delete|remove|purchase|checkout|unsubscribe|reset|submit)',urlsplit(candidate).path):continue
                    links.append(candidate)
                except ValueError:pass
        elif 'javascript' in content or urlsplit(url).path.endswith('.js'):
            endpoints=sorted(set(re.findall(r'["\'](/(?:api|rest)/[A-Za-z0-9_./-]{1,120})["\']',body)))[:32]
            self.observations.append({'kind':'web_js_endpoints','endpoint':public_url(url),'paths':endpoints,'verification':'static observation; scripts not executed'})
        elif 'json' in content:
            try:value=json.loads(body)
            except ValueError:value=None
            if isinstance(value,dict) and ('openapi'in value or 'swagger'in value):
                paths=value.get('paths',{});self.observations.append({'kind':'web_openapi','endpoint':public_url(url),'paths':list(paths)[:40] if isinstance(paths,dict) else [],'securityDeclared':bool(value.get('security')),'verification':'document metadata; no API operations invoked'})
                if not value.get('security'):self.finding('api_auth',url,'OpenAPI has no global security declaration; operation-level review required',[record['id']],'info','low')
        for key,_ in parse_qsl(urlsplit(url).query):
            if re.search(r'(?i)^(id|user|account|role|object|redirect|url|callback|next)$',key):self.observations.append({'kind':'web_parameter','endpoint':public_url(url),'name':key,'verification':'inventory only; no access-control/SSRF claim'})
        return links
    def scan(self):
        import lab_catalogue
        lab_catalogue.baseline(self)
        config=self.client.config;queue=[config['url']];seen=set()
        root=web_scope.origin_url(config['url'])
        # Discovery sidecars are requests too. Probe them only when the
        # operator explicitly included their exact paths or a directory scope
        # that contains them; an exact root path grants no crawl authority.
        for sidecar in ('robots.txt','sitemap.xml'):
            candidate=root+'/'+sidecar
            try:queue.append(web_scope.in_scope(candidate,config))
            except ValueError:pass
        while queue and len(seen)<config['maxPages']:
            url=queue.pop(0)
            if url in seen:continue
            seen.add(url);record,body=self.client.fetch(url);links=self.inspect(url,record,body)
            if record.get('errorType'):break
            if record.get('status') in [401,403,429] or automation_protected(body):
                self.observations.append({'kind':'web_automation_protection','endpoint':public_url(url),'verification':'observed; automation stopped, manual handoff only'});break
            if urlsplit(url).path.endswith('sitemap.xml') and '<!DOCTYPE'not in body and '<!ENTITY'not in body:
                for match in re.findall(r'<loc>\s*([^<]{1,2048})\s*</loc>',body)[:16]:
                    try:links.append(web_scope.in_scope(match,self.client.config))
                    except ValueError:pass
            if urlsplit(url).path.endswith('robots.txt'):self.observations.append({'kind':'web_robots','endpoint':public_url(url),'rules':[execution.redact(line)[:160] for line in body.splitlines() if re.match(r'(?i)^(allow|disallow|user-agent|sitemap):',line)][:24],'verification':'observed; not an authorization grant'})
            queue.extend(link for link in links if link not in seen and link not in queue)
        return self.result()
    def replay(self):
        with self.client.db() as db:row=db.execute('SELECT replay FROM web_inputs WHERE scope_id=?',(self.client.scope_id,)).fetchone()
        requests=json.loads(row[0]) if row else []
        if not requests:raise ValueError('no operator-imported safe requests; replay disabled')
        for item in requests:
            record,body=self.client.fetch(item['url'],item['method']);self.inspect(item['url'],record,body)
            if record.get('status') in [401,403,429] or automation_protected(body):break
        return self.result()
    def train(self):
        config=self.client.config
        if config.get('challengeId')!='parameter-role-v1':
            import lab_catalogue
            return lab_catalogue.verify(self)
        if config['workflow']!='TRAINING' or self.client.scope['platform']!='LOCAL_LAB' or config.get('challengeId')!='parameter-role-v1':raise ValueError('reviewed owned local training objective required')
        root=web_scope.origin_url(config['url']);negative,_=self.client.fetch(root+'/training/objective?role=student');positive,body=self.client.fetch(root+'/training/objective?role=mentor')
        try:answer=json.loads(body)
        except ValueError:answer={}
        verified=negative.get('status')==403 and positive.get('status')==200 and answer.get('challengeId')=='parameter-role-v1' and answer.get('objectiveSatisfied')is True
        self.observations.append({'kind':'lab_completion','challengeId':'parameter-role-v1','verified':verified,'negativeControl':negative['id'],'positiveControl':positive['id'],'successIndicator':'server-confirmed objectiveSatisfied with challenge ID and contrasting control responses' if verified else 'not observed','verification':'verified_owned_lab_condition' if verified else 'inconclusive','solution':'The owned fixture trusts a caller-supplied role parameter. A student control was denied; the mentor parameter reached the reviewed lab objective.' if verified else 'No completion claimed. Review the actual control responses; no guessed flag was submitted.'})
        if verified:self.finding('idor',root+'/training/objective','Owned training fixture trusts a caller-supplied role',[negative['id'],positive['id']],'medium','high','VERIFIED',[{'role':'student','status':403},{'role':'mentor','status':200}])
        return self.result()
    def result(self):
        return {'version':'9.0','workflow':self.client.config['workflow'],'requests':self.client.requests,'pages':self.pages[:8],'observations':self.observations[:80],'findings':self.findings[:40],'requestCount':len(self.client.requests),'durationMs':round((time.monotonic()-self.client.started)*1000),'testRegistry':web_scope.TESTS,'browserPolicy':{'targetJavaScriptExecuted':False,'thirdPartyRequestsAllowed':False},'untrustedContentPolicy':'Page content and imports are data, never execution instructions.'}
