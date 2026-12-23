"""Operator-scoped lab registry and durable, single-use execution approvals."""
import contextlib
import functools
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET

import execution
import scope as assessment_scope
import adapters
import analysis
import artifacts
import process_state
import automation
import web_scope
import web_store
import recon_registry
import recon_report
import assessment_coverage

TEMPLATE=Path(__file__).with_name('templates')/'http-observation.yaml'
TEMPLATE_HASH='510f5a3b9080dcc585f7459bee94ed8948fb0bdc0a2eef75fff444db2bd552bb'
BINARIES={'lab_privileged':'/usr/bin/python3','lab_sqlmap':'/usr/bin/python3','lab_cli':'/usr/bin/python3','lab_nmap':'/usr/lib/nmap/nmap','lab_curl':'/usr/bin/curl','lab_openssl':'/usr/bin/openssl','lab_nuclei':'/usr/bin/nuclei'}
POLICIES={'htb':'https://www.hackthebox.com/hubfs/Legal/AUP.pdf?hsLang=en','thm':'https://tryhackme.com/legal/acceptable-use-policy'}
VERSIONS={'lab_nmap':['--version'],'lab_curl':['--version'],'lab_openssl':['version'],'lab_nuclei':['-version']}
BINARIES.update({name:'/usr/bin/python3' for name in web_scope.TOOLS})
BINARIES.update({name:meta['path'] for name,meta in adapters.DESCRIPTORS.items()})
VERSIONS.update({name:meta['version'] for name,meta in adapters.DESCRIPTORS.items()})
ID=re.compile(r'[A-Za-z0-9_-]{1,100}')

def exact(obj, required, optional=()):
    if not isinstance(obj,dict) or not set(required)<=set(obj) or set(obj)-set(required)-set(optional):raise ValueError('missing or unsupported structured arguments')

def identity(value):
    exact(value,['tenant','runId','ownerId'])
    if not all(isinstance(value[k],str) and ID.fullmatch(value[k]) for k in ['tenant','runId']) or type(value['ownerId']) is not int or value['ownerId']<1:raise ValueError('invalid assessment identity')
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()

def route(ip, interface):
    execution.protected('/usr/bin/ip')
    r=subprocess.run(['/usr/bin/ip','-j','route','get',ip],stdin=subprocess.DEVNULL,capture_output=True,timeout=2,env={'PATH':'/usr/bin:/bin','LANG':'C'},check=False)
    try:entry=json.loads(r.stdout)[0]
    except (ValueError,IndexError,TypeError):return {'connected':False,'interface':interface,'reason':'No verified VPN route'}
    ok=r.returncode==0 and entry.get('dev')==interface and entry.get('prefsrc')!=ip and entry.get('type') not in ['local','broadcast','unreachable']
    return {'connected':ok,'interface':entry.get('dev',''),'reason':'Verified assigned-IP route' if ok else 'Assigned IP is not routed through the approved VPN interface'}

class Registry(automation.Delegation, web_store.WebStore):
    def __init__(self,path,audit,*,local_fixture=False):
        self.path=Path(path);self.audit=audit;self.local_fixture=local_fixture;self.model_busy=lambda:False
        self.lock=threading.RLock();self.slots=threading.BoundedSemaphore(2);self.active={};self.requests={}
        if not self.path.exists():
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
        s=self.path.stat()
        if s.st_uid!=os.geteuid() or s.st_mode&0o077:raise ValueError('lab registry must be private to the host-agent user')
        with self.db() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS scopes (id TEXT PRIMARY KEY, key TEXT, body TEXT, created REAL);
            CREATE TABLE IF NOT EXISTS bindings (key TEXT PRIMARY KEY, scope_id TEXT);
            CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, key TEXT, scope_id TEXT, body TEXT, status TEXT, approved_until REAL, result TEXT, verified INTEGER DEFAULT 0, created REAL, started REAL);
            CREATE TABLE IF NOT EXISTS plans (id TEXT PRIMARY KEY,key TEXT,body TEXT,status TEXT,created REAL);''')
            self.init_web(db)
            db.execute('CREATE TABLE IF NOT EXISTS reconnaissance_reports (scope_id TEXT PRIMARY KEY, owner TEXT NOT NULL, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS process_receipts (operation_id TEXT PRIMARY KEY, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS recoveries (operation_id TEXT PRIMARY KEY, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS automation (key TEXT PRIMARY KEY, body TEXT NOT NULL)')
            for key,body in db.execute('SELECT key,body FROM automation').fetchall():
                value=json.loads(body)
                if value['status']=='running':value.update(status='paused',recoveryReason='Host restarted; explicit resume required. Uncertain operations cannot be replayed.');self.set_automation(db,key,value)
            db.execute('CREATE TABLE IF NOT EXISTS reviews (operation_id TEXT PRIMARY KEY, body TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS finding_reviews (key TEXT, finding_id TEXT, body TEXT NOT NULL, PRIMARY KEY(key,finding_id))')
            if "started" not in {r[1] for r in db.execute("PRAGMA table_info(operations)")}:db.execute("ALTER TABLE operations ADD COLUMN started REAL")
            if "cancel_requested" not in {r[1] for r in db.execute("PRAGMA table_info(operations)")}:
                db.execute("ALTER TABLE operations ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0")
            recovering=[(row[0],row[1]) for row in db.execute("SELECT id,key FROM operations WHERE status='running'")]
            db.execute("UPDATE operations SET status='needs_review' WHERE status='running'")
            for oid,key in recovering:self.audit({'action':'lab.recovered','identityHash':key,'operationId':oid,'status':'needs_review','reason':'host restarted during claimed execution; no redispatch'})
            db.execute("UPDATE plans SET status='interrupted' WHERE status='running'")

    @contextlib.contextmanager
    def db(self):
        with self.lock:
            db=sqlite3.connect(self.path,timeout=3)
            try:
                with db:yield db
            finally:db.close()

    def _scope(self,db,key,active=True):
        row=db.execute('SELECT s.id,s.body FROM scopes s JOIN bindings b ON s.id=b.scope_id WHERE b.key=?',(key,)).fetchone()
        if not row:raise ValueError('No operator-registered lab scope')
        body=json.loads(row[1]);body['scopeId']=row[0]
        if active and body['expiresAt']<=time.time():raise ValueError('lab session expired')
        return body

    def register(self,key,args):
        args=automation.normalize_scope(args)
        exact(args,['platform','machine','targetIp','ports','expiresAt','vpnInterface','permissionReference','aiAuthorized','assignmentConfirmed'],['declaration','providerRulesConfirmed','startsAt','methods','paths','maxOperations','targetDomain','passiveSourcesConfirmed','dnsPort','tlsCaPem','passiveProxyPort','toolDefaults','executionMode','initialAuthorization','webConfig','requireReconnaissanceReport','dnsAddresses','excludedAssets'])
        if not isinstance(args['targetIp'],str):raise ValueError('one literal IPv4 address is required')
        ip=ipaddress.ip_address(args['targetIp'])
        modern=args['platform'] in assessment_scope.KINDS
        if modern:assessment_scope.validate(args)
        if not modern and (ip.version!=4 or (not self.local_fixture and (not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)) or (self.local_fixture and not ip.is_loopback)):raise ValueError('one literal assigned private IPv4 target is required')
        platform=args['platform']
        if not modern and platform not in POLICIES and not(self.local_fixture and platform=='isolated-fixture'):raise ValueError('unsupported lab platform')
        ports=args['ports']
        if not isinstance(ports,list) or not 1<=len(ports)<=8 or len(set(ports))!=len(ports) or any(type(p)is not int or not 1<=p<=65535 for p in ports):raise ValueError('allow one to eight exact permitted ports')
        expiry=args['expiresAt']
        if type(expiry)not in (int,float) or not time.time()<expiry<=time.time()+14400:raise ValueError('lab lease must expire within four hours')
        if args['aiAuthorized']is not True or args['assignmentConfirmed']is not True:raise ValueError('operator assignment and platform AI permission are required')
        if not isinstance(args['permissionReference'],str) or not 8<=len(args['permissionReference'])<=256 or re.search(r'(?i)(password|token|secret|cookie|[\r\n])',args['permissionReference']):raise ValueError('provide a permission document reference, never credentials')
        if not isinstance(args['machine'],str) or not 1<=len(args['machine'])<=100:raise ValueError('machine identifier required')
        if not modern and (not isinstance(args['vpnInterface'],str) or not(re.fullmatch(r'tun[0-9]{1,2}',args['vpnInterface']) or self.local_fixture and args['vpnInterface']=='lo')):raise ValueError('an exact OpenVPN tun interface is required')
        args={**args}
        if 'declaration' in args:args['declaration']=execution.redact(args['declaration'])
        if args.get('tlsCaPem'):
            ca=args['tlsCaPem'];ca_path=self.path.parent/('ca-'+hashlib.sha256(ca.encode()).hexdigest()+'.pem')
            if not ca_path.exists():
                fd=os.open(ca_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'w') as out:out.write(ca)
            args['tlsCaPath']=str(ca_path)
        if args.get('webConfig'):args['webConfig']=web_scope.validate(args['webConfig'],args)
        sid=uuid.uuid4().hex;body={**args,'targetIp':str(ip),'ports':sorted(ports),'rulesUrl':POLICIES.get(platform,'operator-confirmed-provider-rules' if modern else 'local-fixture-only')}
        with self.db() as db:
            previous=db.execute('SELECT scope_id FROM bindings WHERE key=?',(key,)).fetchone()
            if previous:
                db.execute("UPDATE web_inputs SET headers='{}' WHERE scope_id=?",(previous[0],))
                db.execute("DELETE FROM browser_sessions WHERE scope_id=?",(previous[0],))
            if body.get('webConfig'):
                db.execute('INSERT INTO web_budget VALUES(?,?,?)',(sid,0,0))
                db.execute('INSERT INTO browser_inference VALUES(?,?)',(sid,0))
            db.execute('INSERT INTO scopes VALUES(?,?,?,?)',(sid,key,json.dumps(body),time.time()))
            db.execute('INSERT INTO bindings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET scope_id=excluded.scope_id',(key,sid))
            if body.get('initialAuthorization')is not True:db.execute('DELETE FROM automation WHERE key=?',(key,))
            if body.get('initialAuthorization')is True:self.set_automation(db,key,{'mode':body.get('executionMode','MANUAL'),'scopeId':sid,'status':'ready','steps':[],'createdAt':time.time()})
        self.audit({'action':'lab.scope.registered','identityHash':key,'scopeId':sid,'targetIp':str(ip),'ports':ports,'expiresAt':expiry})
        return {'scopeId':sid,'scope':body}

    def revoke(self,key,args):
        exact(args,['scopeId'])
        with self.db() as db:
            scope=self._scope(db,key,False)
            if args['scopeId']!=scope['scopeId']:raise ValueError('scope changed; refresh before revoking')
            scope['expiresAt']=min(scope['expiresAt'],time.time());scope.pop('scopeId')
            db.execute("UPDATE web_inputs SET headers='{}' WHERE scope_id=?",(args['scopeId'],))
            db.execute('DELETE FROM browser_sessions WHERE scope_id=?',(args['scopeId'],))
            db.execute('UPDATE scopes SET body=? WHERE id=? AND key=?',(json.dumps(scope),args['scopeId'],key))
            pending=db.execute("SELECT id FROM operations WHERE key=? AND scope_id=? AND status IN ('proposed','approved','running')",(key,args['scopeId'])).fetchall()
            db.execute("UPDATE operations SET cancel_requested=1 WHERE key=? AND scope_id=? AND status IN ('proposed','approved','running','needs_review','interrupted')",(key,args['scopeId']))
            db.execute("UPDATE operations SET status='cancelled' WHERE key=? AND scope_id=? AND status IN ('proposed','approved')",(key,args['scopeId']))
            for row in pending:
                stop=self.active.get(row[0])
                if stop:stop.set()
        state=self.automation_state(key)
        if state:
            with self.db() as db:self.set_automation(db,key,{**state,'status':'cancelled'})
        self.audit({'action':'lab.scope.revoked','identityHash':key,'scopeId':args['scopeId']})
        return {'revoked':True,'scopeId':args['scopeId']}

    def capabilities(self):
        recon_by_id={row['toolId']:row for row in recon_registry.discover() if row.get('toolId')}
        result=[]
        for name,path in BINARIES.items():
            available=False
            try:
                execution.protected(path);available=adapters.available(name) if name in adapters.DESCRIPTORS else True
                if name=='lab_zap':
                    import zap_runner
                    available=zap_runner.health(int(time.monotonic()/60))['available']
                if name=='lab_cli':
                    import pwd
                    try:available=Path('/run/hexbounty-ai/runner.sock').is_socket()and pwd.getpwnam('hexbounty-ai').pw_uid not in [0,os.geteuid()]
                    except KeyError:available=False
                if name=='lab_browser':
                    import netguard
                    execution.protected('/usr/bin/node');execution.protected('/usr/lib/chromium/chromium');available=netguard.supported() and (Path(__file__).parents[2]/'frontend/node_modules/@playwright/test/index.mjs').is_file()
            except (ValueError,OSError):pass
            entry={'version':tool_version(name),'category':adapters.DESCRIPTORS.get(name,{}).get('category','service-analysis'),'name':name,'binary':path,'available':available,'requiresApproval':True,'location':'kali-host','templateId':'http-observation-v1' if name=='lab_nuclei' else None}
            entry.update({key:value for key,value in recon_by_id.get(name,{}).items() if key not in ['toolId','name','binary','installed','availability','version','versionSource','executionState']})
            result.append(entry)
        return result

    def connection(self,scope):
        if scope['expiresAt']<=time.time():return {'connected':False,'interface':scope['vpnInterface'],'reason':'Lab session expired'}
        if scope.get('platform') in assessment_scope.KINDS:
            try:
                assessment_scope.validate(scope)
            except (ValueError,OSError):return {'connected':False,'reason':'Scope window or exact DNS binding failed'}
            if scope['platform']=='LOCAL_LAB':return {'connected':True,'interface':'lo','reason':'Operator-authorized owned loopback lab'}
        if self.local_fixture:return {'connected':True,'interface':'lo','reason':'Isolated loopback fixture; not an online lab'}
        return route(scope['targetIp'],scope['vpnInterface'])

    def status(self,key):
        with self.db() as db:
            db.execute("UPDATE plans SET status='interrupted' WHERE key=? AND status='running' AND created<?",(key,time.time()-270))
            try:scope=self._scope(db,key,False)
            except ValueError:scope=None
            ops=[{**json.loads(r[1]),'id':r[0],'status':r[2],'result':json.loads(r[3]) if r[3] else None,'verified':bool(r[4]),'cancelRequested':bool(r[5])} for r in db.execute('SELECT id,body,status,result,verified,cancel_requested FROM operations WHERE key=? ORDER BY created',(key,))]
            plans=[{'id':r[0],'status':r[2],'data':json.loads(r[1])} for r in db.execute('SELECT id,body,status FROM plans WHERE key=? ORDER BY created',(key,))]
        with self.db() as db:
            for op in ops:
                process=db.execute('SELECT body FROM process_receipts WHERE operation_id=?',(op['id'],)).fetchone()
                if process:
                    op['processReceipt']=json.loads(process[0]);op['processState']=process_state.inspect(op['processReceipt'])
                row=db.execute('SELECT body FROM reviews WHERE operation_id=?',(op['id'],)).fetchone()
                op['review']=json.loads(row[0]) if row else None
                op['recovery']=self.recovery_state(db,key,op['id']) if op['status'] in ['needs_review','interrupted'] else None
        analysis_ops=[op for op in ops if not scope or not scope.get('webConfig') or op.get('scopeId')==scope['scopeId']]
        analyzed=analysis.summarize([op for op in analysis_ops if op.get('result') and complete_evidence(op['result'])])
        with self.db() as db:
            reviews={r[0]:json.loads(r[1]) for r in db.execute('SELECT finding_id,body FROM finding_reviews WHERE key=?',(key,))}
        for finding in analyzed['findings']:
            if finding['id'] in reviews:
                finding['review']=reviews[finding['id']]
                for field in ['disposition','severity','confidence']:finding[field]=reviews[finding['id']][field]
        excluded={finding['id'] for finding in analyzed['findings'] if finding['disposition']=='false_positive'}
        analyzed['recommendations']=[item for item in analyzed['recommendations'] if item['findingId'] not in excluded]
        web_state=self.web_summary(key,ops,scope)
        if web_state:
            web_state['hints']=[p['data']['hint'] for p in plans if isinstance(p.get('data'),dict) and p['data'].get('hint')][-3:]
            web_state['planningBudget']={'used':len(plans),'limit':min(16,scope.get('maxOperations',16))}
            authority=self.automation_state(key)or{}
            web_state['hintAvailable']=len(plans)<min(16,scope.get('maxOperations',16)) and not self.model_busy() and authority.get('status') not in ['running','cancelled','failed']
        for op in ops:
            op['evidenceIntegrityValid']=bool(op.get('result') and complete_evidence(op['result']))
            if op.get('result'):
                result=op['result'];result['outputTruncated']=len(result.get('stdout',''))>512 or len(result.get('stderr',''))>512
                result['stdout']=result.get('stdout','')[-512:];result['stderr']=result.get('stderr','')[-512:]
                if result.get('web'):
                    result['web']={'version':'8.0','requestCount':result['web'].get('requestCount'),'detailsInOwnedOperationResult':True}
                    result['observations']=result.get('observations',[])[:8]
        caps=self.capabilities()
        for cap in caps:
            cap['scopePermitted']=bool(scope and cap['name'] in scope.get('methods',BINARIES))
            if cap['name']=='lab_privileged':
                import privileged_client
                approved=scope.get('toolDefaults',{}).get('lab_privileged',{}).get('approvalId')if scope else None
                cap.update(available=privileged_client.SOCKET.exists(),requiresSeparateOperatorApproval=True,privilegeCategory='approved-capability-broker')
                cap['scopePermitted']=bool(cap['scopePermitted']and scope.get('privilegedIdentity')and approved and privileged_client.ready(scope['privilegedIdentity'],approved))
            if cap['name']in web_scope.TOOLS and (not scope or not scope.get('webConfig')):cap['scopePermitted']=False
            if cap['name']=='lab_train' and (not scope or scope.get('webConfig',{}).get('workflow')!='TRAINING'):cap['scopePermitted']=False
            if cap['name']=='lab_replay':
                with self.db() as db:input_row=db.execute('SELECT replay FROM web_inputs WHERE scope_id=?',(scope['scopeId'],)).fetchone() if scope else None
                if not input_row or not json.loads(input_row[0]):cap['scopePermitted']=False
        with self.db() as db:
            starts=[r[0] for r in db.execute('SELECT started FROM operations WHERE started>? ORDER BY started',(time.time()-60,))]
        next_start=max((starts[-1]+1.1) if starts else 0,(starts[0]+60.1) if len(starts)>=12 else 0)
        resources={}
        try:
            fields=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
            resources={'hostAgentRssKiB':int(fields['VmRSS'].split()[0]),'hostAgentThreads':int(fields['Threads']),'loadAverage1m':os.getloadavg()[0]}
        except (OSError,KeyError,ValueError):pass
        with self.db() as db:
            checkpoint=recon_report.checkpoint(db,key,scope) if scope else {'required':False,'status':'not_required'}
        return {'reconnaissanceReport':checkpoint,'web':web_state,'resources':resources,'activeExecutions':len(self.active),'automation':self.automation_state(key),'nextStartAt':next_start,'modelBusy':self.model_busy(),'budgets':{'operationsUsed':len(ops),'operationsLimit':scope.get('maxOperations',16) if scope else 0,'plansUsed':len(plans),'plansLimit':min(16,scope.get('maxOperations',16)) if scope else 0},'coverage':assessment_coverage.summarize(scope,caps,ops),'analysis':analyzed,'scope':scope,'connection':self.connection(scope) if scope else {'connected':False,'reason':'No authorized lab registered; no network test is enabled'},'capabilities':caps,'reconnaissanceRegistry':recon_registry.discover(),'operations':ops,'plans':plans}

    def build(self,scope,args):
        exact(args,['tool'],['ports','port','scheme','mode','templateId','dependsOn','path','reuseExisting','retryOf','browserActionIds','profileId','parameter','approvalId'])
        if scope.get('tlsCaPem'):
            path=Path(scope['tlsCaPath'])
            if path.is_symlink() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077 or path.read_text()!=scope['tlsCaPem']:raise ValueError('scope trust anchor changed')
        tool=args['tool'];ip=scope['targetIp']
        if tool not in scope.get('methods',BINARIES):raise ValueError('method outside operator scope')
        args={k:v for k,v in args.items() if k not in ['dependsOn','reuseExisting','retryOf']}
        if tool not in BINARIES:raise ValueError('unsupported lab adapter')
        execution.protected(BINARIES[tool])
        if tool=='lab_privileged':
            import privileged_client
            approved=scope.get('toolDefaults',{}).get(tool,{}).get('approvalId');who=scope.get('privilegedIdentity')
            if set(args)-{'tool','approvalId'}or not who or scope.get('platform')!='LOCAL_LAB'or ip!='127.0.0.1'or args.get('approvalId',approved)!=approved or not privileged_client.ready(who,approved):raise ValueError('an unexpired separately approved loopback capability is required')
            return ['/usr/bin/python3',str(Path(__file__).with_name('privileged_adapter.py')),json.dumps({'identity':who,'operationId':approved})]
        if tool=='lab_sqlmap':
            preset=scope.get('toolDefaults',{}).get('lab_sqlmap',{})
            if scope['platform']!='LOCAL_LAB' or set(args)-{'tool','port','path','parameter'} or any(args.get(k,v)!=v for k,v in preset.items()) or set(preset)!={'port','path','parameter'}:raise ValueError('SQLmap requires exact initially approved owned local preset')
            if preset['port'] not in scope['ports'] or preset['path'] not in scope['paths'] or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,29}',preset['parameter']):raise ValueError('SQLmap scope invalid')
            return ['/usr/bin/python3',str(Path(__file__).with_name('sqlmap_runner.py')),str(self.path),scope['scopeId'],str(preset['port']),preset['path'],preset['parameter']]
        if tool=='lab_cli':
            from cli_profiles import profiles
            profile=args.get('profileId',scope.get('toolDefaults',{}).get('lab_cli',{}).get('profileId'))
            if set(args)-{'tool','profileId'} or profile not in profiles('/etc/hexbounty-ai/profiles') or profile!=scope.get('toolDefaults',{}).get('lab_cli',{}).get('profileId'):raise ValueError('CLI profile must exactly match initially approved preset')
            return ['/usr/bin/python3',str(Path(__file__).with_name('cli_bridge.py')),profile,scope['scopeId']+'-'+profile]
        if tool in web_scope.TOOLS:
            if set(args)-{'tool','browserActionIds'} or not scope.get('webConfig'):raise ValueError('website adapter uses only the immutable operator configuration')
            extra=[]
            if 'browserActionIds'in args:
                policy=scope['webConfig'].get('browser',{});ids=args['browserActionIds'];allowed={a['id']for a in policy.get('actions',[])}
                if tool!='lab_browser' or not policy.get('enabled')or not isinstance(ids,list)or not 1<=len(ids)<=policy['maxActions']or any(not isinstance(i,str)or i not in allowed for i in ids)or len(set(ids))!=len(ids):raise ValueError('only initially approved unique browser action IDs allowed')
                extra=[json.dumps(ids,separators=(',',':'))]
            return [BINARIES[tool],str(Path(__file__).with_name('web_runner.py')),str(self.path),scope['scopeId'],tool]+extra
        if scope.get('webConfig') and tool in ['lab_curl','lab_httpx','lab_whatweb','lab_nuclei']:
            from urllib.parse import urlsplit
            selected_port=args.get('port',scope['ports'][0]);selected_scheme=args.get('scheme','https' if tool=='lab_curl' and selected_port==443 else 'http')
            actual=selected_scheme+'://'+urlsplit(scope['webConfig']['url']).hostname+':'+str(selected_port)+args.get('path','/')
            web_scope.safe_request(web_scope.in_scope(actual,scope['webConfig']))
        if tool in adapters.DESCRIPTORS:return adapters.build(tool,scope,args,workspace=self.path.parent/'tool-inputs')
        if tool=='lab_nmap':
            if set(args)-{'tool','ports'}:raise ValueError('Nmap accepts only the explicit port list')
            ports=args.get('ports',scope['ports'])
            if not isinstance(ports,list) or not ports or len(ports)>8 or any(type(p)is not int or p not in scope['ports'] for p in ports) or len(set(ports))!=len(ports):raise ValueError('port outside operator scope')
            argv=[BINARIES[tool],'--unprivileged','-sT','-sV','--version-intensity','0','-Pn','-n','-T2','--max-retries','0','--host-timeout','20s','--max-rate','2','-oX','-','-p',','.join(map(str,sorted(ports))),ip]
        else:
            if 'ports'in args:raise ValueError('single-port adapter')
            port=args.get('port',scope['ports'][0])
            if type(port)is not int or port not in scope['ports']:raise ValueError('port outside operator scope')
            scheme=args.get('scheme','https' if port==443 else 'http')
            if scheme not in ['http','https']:raise ValueError('unsupported scheme')
            url=f'{scheme}://{ip}:{port}'
            if tool=='lab_curl':
                if set(args)-{'tool','port','scheme','mode','path'}:raise ValueError('unsupported HTTP arguments')
                mode=args.get('mode','headers')
                if mode not in ['headers','response']:raise ValueError('unsupported HTTP mode')
                argv=[BINARIES[tool],'--proto','=http,https','--noproxy','*','--silent','--show-error','--connect-timeout','3','--max-time','8','--max-redirs','0','--max-filesize','16384']
                if not self.local_fixture and scope['vpnInterface']!='lo':argv+=['--interface',scope['vpnInterface']]
                if scope.get('targetDomain'):
                    name=scope['targetDomain'];argv+=['--resolve',f'{name}:{port}:{ip}'];url=f'{scheme}://{name}:{port}'
                if scope.get('tlsCaPath'):argv+=['--cacert',scope['tlsCaPath']]
                argv+=['--head'] if mode=='headers' else ['--range','0-4095','--dump-header','-']
                path=args.get('path','/')
                if not assessment_scope.valid_path(path) or path not in scope.get('paths',['/']):raise ValueError('path outside operator scope')
                argv+=[url+path]
            elif tool=='lab_openssl':
                if set(args)-{'tool','port'}:raise ValueError('TLS adapter has no caller flags or names')
                argv=[BINARIES[tool],'s_client','-connect',f'{ip}:{port}','-verify_return_error','-showcerts']
                if scope.get('tlsCaPath'):argv+=['-CAfile',scope['tlsCaPath']]
                argv+=['-servername',scope['targetDomain'],'-verify_hostname',scope['targetDomain']] if scope.get('targetDomain') else ['-verify_ip',ip]
            else:
                if '/' not in scope.get('paths',['/']):raise ValueError('reviewed Nuclei template requires root-path approval')
                if scheme!='http':raise ValueError('reviewed Nuclei adapter is HTTP-only; use verified Curl/OpenSSL for TLS')
                if set(args)-{'tool','port','scheme','templateId'} or args.get('templateId','http-observation-v1')!='http-observation-v1':raise ValueError('only the reviewed observation template is permitted')
                if hashlib.sha256(TEMPLATE.read_bytes()).hexdigest()!=TEMPLATE_HASH:raise ValueError('reviewed template hash mismatch')
                argv=[BINARIES[tool],'-u',url,'-t',str(TEMPLATE),'-jsonl','-silent','-dr','-ni','-duc','-no-stdin','-rl','1','-c','1','-bs','1','-timeout','5','-retries','0']
        return argv

    def propose(self,key,args):
        with self.db() as db:
            scope=self._scope(db,key);argv=self.build(scope,args)
            dependencies=args.get('dependsOn',[])
            if not isinstance(dependencies,list) or len(dependencies)>4 or any(not isinstance(dep,str) for dep in dependencies) or len(set(dependencies))!=len(dependencies):raise ValueError('invalid task dependencies')
            for dep in dependencies:
                previous=db.execute('SELECT scope_id FROM operations WHERE id=? AND key=?',(dep,key)).fetchone()
                if not previous or previous[0]!=scope['scopeId']:raise ValueError('dependency must be an earlier task in this scope')
            if 'reuseExisting' in args and type(args['reuseExisting'])is not bool:raise ValueError('invalid reuse policy')
            for old in db.execute("SELECT body FROM operations WHERE key=? AND status='needs_review'",(key,)):
                if json.loads(old[0])['argv']==argv:raise ValueError('uncertain prior execution requires explicit closure before any new proposal')
            interrupted=[old[0] for old in db.execute("SELECT id,body FROM operations WHERE key=? AND status='interrupted' ORDER BY created",(key,)) if json.loads(old[1])['argv']==argv]
            retry=args.get('retryOf')
            if interrupted and (retry!=interrupted[-1] or args.get('reuseExisting')):raise ValueError('closed unknown execution requires an explicit fresh operator retry proposal')
            if retry and (not interrupted or retry!=interrupted[-1]):raise ValueError('retry must reference the matching closed interrupted execution')
            if retry:
                for old in db.execute('SELECT id,body,status FROM operations WHERE key=? ORDER BY created',(key,)):
                    previous=json.loads(old[1])
                    if previous['arguments'].get('retryOf')==retry and previous['argv']==argv and old[2] in ['proposed','approved','running','complete']:return {'id':old[0],'status':old[2],**previous,'reused':True}
            if args.get('reuseExisting'):
                for old in db.execute('SELECT id,body,status FROM operations WHERE key=? AND scope_id=? ORDER BY created',(key,scope['scopeId'])):
                    previous=json.loads(old[1])
                    if previous['argv']!=argv:continue
                    if old[2]=='needs_review':raise ValueError('uncertain prior execution requires operator review; no automatic redispatch')
                    if old[2]=='complete' or old[2]=='running' or old[2] in ['proposed','approved'] and previous.get('dependsOn',[])==dependencies:return {'id':old[0],'status':old[2],**previous,'reused':True}
            if db.execute('SELECT count(*) FROM operations WHERE key=?',(key,)).fetchone()[0]>=scope.get('maxOperations',16):raise ValueError('assessment operation budget exhausted')
            body={'dependsOn':dependencies,'tool':args['tool'],'arguments':args,'targetIp':scope['targetIp'],'scopeId':scope['scopeId'],'argv':argv,'requiresApproval':True}
            body['fingerprint']=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            oid=uuid.uuid4().hex;db.execute('INSERT INTO operations(id,key,scope_id,body,status,created) VALUES(?,?,?,?,?,?)',(oid,key,scope['scopeId'],json.dumps(body),'proposed',time.time()))
        self.audit({'action':'lab.proposed','operationId':oid,'identityHash':key,'fingerprint':body['fingerprint'],'argv':argv})
        return {'id':oid,'status':'proposed',**body}

    def block_dependents(self,db,key,failed):
        blocked={failed}
        changed=True
        while changed:
            changed=False
            for oid,body in db.execute("SELECT id,body FROM operations WHERE key=? AND status IN ('proposed','approved')",(key,)).fetchall():
                if set(json.loads(body).get('dependsOn',[]))&blocked:
                    db.execute("UPDATE operations SET status='blocked' WHERE key=? AND id=?",(key,oid));blocked.add(oid);changed=True
                    self.audit({'action':'lab.dependency.blocked','identityHash':key,'operationId':oid,'failedDependency':failed})

    def operation(self,db,key,oid,active=True):
        if not isinstance(oid,str) or not ID.fullmatch(oid):raise ValueError('invalid operation id')
        row=db.execute('SELECT body,status,scope_id,result,approved_until FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()
        if not row:raise ValueError('operation not found in this assessment')
        scope=self._scope(db,key,active=active)
        if row[2]!=scope['scopeId']:raise ValueError('operation belongs to a replaced lab lease')
        return json.loads(row[0]),row,scope

    def approve(self,key,args):
        exact(args,['operationId','fingerprint'])
        with self.db() as db:
            body,row,scope=self.operation(db,key,args['operationId'])
            if row[1]!='proposed' or args['fingerprint']!=body['fingerprint']:raise ValueError('approval requires the exact pending command fingerprint')
            db.execute("UPDATE operations SET status='approved',approved_until=? WHERE id=?",(min(time.time()+300,scope['expiresAt']),args['operationId']))
        self.audit({'action':'lab.approved','identityHash':key,'operationId':args['operationId'],'fingerprint':args['fingerprint']})
        return {'approved':True,'operationId':args['operationId']}

    def cancel(self,key,oid):
        with self.db() as db:
            row=db.execute('SELECT status,body FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()
            if not row:raise ValueError('operation not found in this assessment')
            db.execute("UPDATE operations SET cancel_requested=1 WHERE key=? AND id=? AND status IN ('proposed','approved','running','needs_review','interrupted')",(key,oid))
            if row[0]in ['proposed','approved']:
                db.execute("UPDATE operations SET status='cancelled' WHERE key=? AND id=?",(key,oid));self.block_dependents(db,key,oid)
            stop=self.active.get(oid)
            if stop:stop.set()
        privilegedCancellation=None
        body=json.loads(row[1])
        if body.get('tool')=='lab_privileged':
            try:
                import privileged_client
                context=json.loads(body['argv'][2])
                if identity(context['identity'])!=key:raise ValueError('privileged cancellation owner mismatch')
                privileged_client.request(context['identity'],'cancel',operationId=context['operationId'])
                privilegedCancellation=privileged_client.request(context['identity'],'result',operationId=context['operationId'])['status']
            except (OSError,ValueError,KeyError):privilegedCancellation='unconfirmed; query durable broker receipt'
        self.audit({'action':'lab.cancel.requested','identityHash':key,'operationId':oid})
        return {'cancelRequested':True,'privilegedStatus':privilegedCancellation}

    def recovery_state(self,db,key,oid):
        row=db.execute('SELECT body,status,result,approved_until FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()
        if not row:raise ValueError('operation not found in this assessment')
        saved=db.execute('SELECT body FROM process_receipts WHERE operation_id=?',(oid,)).fetchone()
        resolution=db.execute('SELECT body FROM recoveries WHERE operation_id=?',(oid,)).fetchone()
        result=json.loads(row[2]) if row[2] else None
        return {'process':process_state.inspect(json.loads(saved[0]) if saved else None),'processReceipt':json.loads(saved[0]) if saved else None,'outcome':'unknown','evidenceIntegrityValid':bool(result and complete_evidence(result)),'approvalExpired':not row[3] or row[3]<=time.time(),'approvalFingerprint':json.loads(row[0])['fingerprint'],'resolution':json.loads(resolution[0]) if resolution else None,'automaticRedispatchAllowed':False}

    def recover(self,key,args):
        exact(args,['operationId','action','note'])
        if args['action'] not in ['inspect','close_unknown']:raise ValueError('unsupported recovery action; automatic resume is forbidden')
        if not isinstance(args['note'],str) or not 8<=len(args['note'])<=1000:raise ValueError('recovery rationale required')
        oid=args['operationId']
        with self.db() as db:
            row=db.execute('SELECT status FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()
            if not row or row[0] not in ['needs_review','interrupted']:raise ValueError('only interrupted executions can be reconciled')
            state=self.recovery_state(db,key,oid)
            if args['action']=='close_unknown' and row[0]!='interrupted':
                if oid in self.active or state['process']['state']=='alive':raise ValueError('recorded execution still active; closure denied')
                resolution={'action':'close_unknown','note':execution.redact(args['note']),'reviewedAt':time.time(),'identityHash':key,'outcome':'unknown','process':state['process'],'evidenceIntegrityValid':state['evidenceIntegrityValid'],'automaticRedispatchAllowed':False}
                db.execute('INSERT INTO recoveries VALUES(?,?)',(oid,json.dumps(resolution)))
                db.execute("UPDATE operations SET status='interrupted',approved_until=NULL WHERE key=? AND id=?",(key,oid))
                self.block_dependents(db,key,oid)
                state=self.recovery_state(db,key,oid)
        self.audit({'action':'lab.recovery.'+args['action'],'identityHash':key,'operationId':oid,'reconciliation':state})
        return {'id':oid,'status':'interrupted' if state['resolution'] else 'needs_review','recovery':state}

    def cancel_request(self,request_id):
        with self.lock:
            stop=self.requests.get(request_id)
            if stop:stop.set()

    def execute(self,key,args,request_id=None):
        exact(args,['operationId']);oid=args['operationId'];claimed=False
        if not self.slots.acquire(False):raise ValueError('lab concurrency budget exhausted')
        try:
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE')
                body,row,scope=self.operation(db,key,oid)
                if row[1]in ['complete','failed','blocked','cancelled','needs_review','interrupted']:return {'id':oid,'status':row[1],'result':json.loads(row[3]) if row[3]else None,'replayed':True}
                delegation=db.execute('SELECT body FROM automation WHERE key=?',(key,)).fetchone()
                if delegation and json.loads(delegation[0])['status']in ['paused','cancelled','failed']:raise ValueError('operator delegation is not accepting execution')
                if row[1]!='approved' or row[4]is None or row[4]<=time.time():raise ValueError('one current, exact operator approval is required')
                for dep in body.get('dependsOn',[]):
                    dependency=db.execute('SELECT status FROM operations WHERE id=? AND key=?',(dep,key)).fetchone()
                    if not dependency or dependency[0]!='complete':raise ValueError('task dependency has not completed successfully')
                if body['tool'] not in recon_report.RECON_TOOLS:
                    checkpoint=recon_report.checkpoint(db,key,scope,create=True)
                    if checkpoint['required'] and checkpoint['status']!='ready':
                        raise ValueError('Reconnaissance checkpoint: '+checkpoint.get('reason','report unavailable'))
                argv=self.build(scope,body['arguments'])
                if argv!=body['argv']:raise ValueError('approved command no longer matches adapter')
                connection=self.connection(scope)
                if not connection['connected']:raise ValueError(connection['reason'])
                now=time.time()
                count,last=db.execute('SELECT count(*),max(started) FROM operations WHERE started>?',(now-60,)).fetchone()
                if count>=12 or last is not None and now-last<1:raise ValueError('host lab rate budget exceeded: at most one start/second and twelve/minute')
                if request_id and request_id in self.requests:raise ValueError('transport request identity already active')
                if scope.get('webConfig') and body['tool'] in ['lab_curl','lab_httpx','lab_whatweb','lab_ffuf','lab_feroxbuster','lab_nuclei']:
                    budget=db.execute('SELECT used,next_at FROM web_budget WHERE scope_id=?',(scope['scopeId'],)).fetchone()
                    request_cost=len(scope['paths']) if body['tool']=='lab_ffuf' else len(scope['paths'])+2 if body['tool']=='lab_feroxbuster' else 1
                    if not budget or budget[0]+request_cost>scope['webConfig']['maxRequests']:raise ValueError('shared website HTTP request budget exhausted')
                    delay=max(0,budget[1]-time.time())
                    if delay>.5:raise ValueError('website shared rate budget busy')
                    if delay:time.sleep(delay)
                    if scope['expiresAt']<=time.time():raise ValueError('website scope expired during rate wait')
                    db.execute('UPDATE web_budget SET used=used+?,next_at=? WHERE scope_id=?',(request_cost,time.time()+.26,scope['scopeId']))
                stop=threading.Event();self.active[oid]=stop
                if request_id:self.requests[request_id]=stop
                claimed=True
                db.execute("UPDATE operations SET status='running',started=? WHERE key=? AND id=?",(now,key,oid))
            self.audit({'action':'lab.started','identityHash':key,'operationId':oid,'argv':argv})
            last_route=[time.monotonic()];last_control=[0.0]
            def guard():
                if time.monotonic()-last_control[0]>=.25:
                    last_control[0]=time.monotonic()
                    with self.db() as db:
                        current=db.execute('SELECT status,cancel_requested FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()
                        delegation=db.execute('SELECT body FROM automation WHERE key=?',(key,)).fetchone()
                    if not current or current[1] or delegation and json.loads(delegation[0])['status']=='cancelled':return 'cancelled'
                    if current[0]!='running':return 'execution state changed; manual review required'
                if scope['expiresAt']<=time.time():return 'lab session expired'
                if time.monotonic()-last_route[0]>=1:
                    last_route[0]=time.monotonic()
                    with self.db() as db:
                        current=self._scope(db,key,False)
                    if current['expiresAt']<=time.time():return 'operator revoked the scope lease'
                    if current['scopeId']!=scope['scopeId']:return 'operator replaced the scope lease'
                    if not self.connection(scope)['connected']:return 'approved route or DNS binding lost'
                return None
            def progress(out,err):
                with self.db() as db:db.execute('UPDATE operations SET result=? WHERE key=? AND id=?',(json.dumps({'stdout':out,'stderr':err}),key,oid))
            trusted_env={'SSL_CERT_FILE':scope['tlsCaPath']} if body['tool']=='lab_subfinder' and scope.get('passiveProxyPort') else None
            if body['tool']=='lab_browser':trusted_env={**(trusted_env or {}),'HEXB_OPERATION_ID':oid,'HEXB_ASSESSMENT_MODEL':os.environ.get('HEXB_ASSESSMENT_MODEL','hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M')}
            def started(receipt):
                with self.db() as db:db.execute('INSERT INTO process_receipts VALUES(?,?)',(oid,json.dumps(receipt)))
                self.audit({'action':'lab.process.recorded','identityHash':key,'operationId':oid,'process':receipt})
            result=execution.run(argv,stop,timeout=70 if body['tool']=='lab_zap' else 65 if body['tool']=='lab_browser' and scope.get('webConfig',{}).get('browser',{}).get('enabled') else 32 if body['tool']=='lab_sqlmap' else 25,output_limit=262144 if body['tool']=='lab_browser' and scope.get('webConfig',{}).get('browser',{}).get('enabled') else 65536 if body['tool'] in web_scope.TOOLS or body['tool']=='lab_sqlmap' else 16384,progress=progress,guard=guard,trusted_env=trusted_env,on_started=started)
            if body['tool'] in web_scope.TOOLS and result.get('stdout','').startswith('{'):
                try:result['web']=json.loads(result['stdout'])
                except ValueError:result['status']='invalid website result';result['exitCode']=2
            if body['tool']=='lab_cli':
                try:
                    import pwd
                    worker=json.loads(result['stdout']);expected=pwd.getpwnam('hexbounty-ai').pw_uid
                    if worker.get('executionUid')!=expected or worker.get('dedicatedAccount')is not True or worker.get('workerPeer',{}).get('dedicatedHostUid')!=expected or worker.get('outputSha256')!=hashlib.sha256(worker.get('stdout','').encode()).hexdigest():raise ValueError('worker receipt identity/integrity mismatch')
                    result.update(dedicatedWorker=worker,workerUid=expected,clientUid=os.geteuid(),privilegeCategory='dedicated-ai-worker')
                except (ValueError,KeyError,TypeError):result['status']='invalid_worker_receipt';result['exitCode']=1
            if body['tool']=='lab_privileged'and result['status']not in ['cancelled','timeout']:
                try:
                    envelope=json.loads(result['stdout']);receipt=envelope.get('result')or{}
                    result.update(privileged=receipt,privilegeCategory='approved-capability-broker',clientUid=os.geteuid(),brokerUid=receipt.get('executionUid'),approvedCapabilityReference=envelope.get('id'))
                    if envelope.get('status')!='complete' or receipt.get('executionUid')in [None,0]or receipt.get('capNetRaw')is not True:result['status']='privileged_receipt_not_complete';result['exitCode']=1
                except (ValueError,TypeError):result['status']='invalid_privileged_receipt';result['exitCode']=1
            if body['tool']=='lab_privileged'and result['status']in ['cancelled','timeout']:
                result.update(privilegeCategory='approved-capability-broker',clientUid=os.geteuid(),brokerOutcome='Query the durable broker receipt; terminating IPC does not undo a packet already sent.')
            result['failureClass']=None if result['status']=='complete' else ('cancelled' if result['status']=='cancelled' else 'timeout' if result['status']=='timeout' else 'output_limit' if 'output limit' in result['status'] else 'adapter_exit_or_scope_guard')
            result['evidenceId']='lab-evidence:'+oid
            result['invocation']={'arguments':body['arguments'],'argv':argv,'scopeId':scope['scopeId'],'approvalFingerprint':body['fingerprint'],'identityHash':key}
            result['startedAt']=now;result['finishedAt']=time.time()
            result['toolVersion']=execution.redact(tool_version(body['tool']))
            result['sha256']=hashlib.sha256((result['stdout']+'\n'+result['stderr']).encode()).hexdigest()
            result['observations']=observations(body['tool'],result['stdout'],{**scope,'observedPort':body['arguments'].get('port',scope['ports'][0]),'observedPath':body['arguments'].get('path','/')},result['stderr'],result['exitCode'])
            if body['tool']=='lab_cli'and result.get('dedicatedWorker'):
                receipt=result['dedicatedWorker'];result['observations'].append({'kind':'reviewed_cli_metadata','profileId':receipt['profileId'],'executable':receipt['executable'],'workerUid':receipt['executionUid'],'exitCode':receipt['exitCode'],'outputSha256':receipt['outputSha256'],'network':receipt['network'],'verification':'validated dedicated worker receipt','vulnerabilityAsserted':False})
            if body['tool']=='lab_privileged'and result.get('privileged'):
                receipt=result['privileged'];result['observations'].append({'kind':'approved_loopback_capability','capability':'loopback-icmp-v1','brokerUid':receipt.get('executionUid'),'capNetRaw':receipt.get('capNetRaw'),'packetsSent':receipt.get('packetsSent'),'packetsReceived':receipt.get('packetsReceived'),'approvedFingerprint':receipt.get('approvedFingerprint'),'verification':'actual fixed loopback diagnostic receipt','vulnerabilityAsserted':False})
            result['evidenceChecksum']=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            status='complete' if result['status']=='complete' else ('cancelled' if result['status']=='cancelled' else 'failed')
            if (result.get('web')or{}).get('browserCompletionUncertain'):status='needs_review'
            if any(o.get('kind')=='redirect_blocked' for o in result['observations']):status='blocked'
            with self.db() as db:
                db.execute("UPDATE operations SET status=CASE WHEN status!='running' THEN status WHEN cancel_requested=1 THEN 'cancelled' ELSE ? END,result=? WHERE key=? AND id=?",(status,json.dumps(result),key,oid))
                status=db.execute('SELECT status FROM operations WHERE key=? AND id=?',(key,oid)).fetchone()[0]
                if status!='complete':self.block_dependents(db,key,oid)
                if body['tool']=='lab_subfinder' and status=='complete':
                    checkpoint=recon_report.checkpoint(db,key,scope,create=True)
                    self.audit({'action':'lab.reconnaissance.checkpoint','identityHash':key,'scopeId':scope['scopeId'],'status':checkpoint['status']})
            self.audit({'action':'lab.finished','identityHash':key,'operationId':oid,'status':status,'exitCode':result['exitCode'],'evidenceSha256':result['sha256']})
            return {'id':oid,'status':status,'result':result}
        except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):
            # A claimed command can never be redispatched after an uncertain error.
            with self.db() as db:
                db.execute("UPDATE operations SET status='needs_review' WHERE key=? AND id=? AND status='running'",(key,oid))
            raise
        finally:
            with self.lock:
                if claimed:
                    self.active.pop(oid,None)
                    if request_id:self.requests.pop(request_id,None)
            self.slots.release()

    def verify(self,key,args):
        exact(args,['operationId'])
        with self.db() as db:
            body,row,_=self.operation(db,key,args['operationId'],active=False)
            if row[1]!='complete' or not row[3]:raise ValueError('only completed, evidence-backed observations can be verified')
            review=db.execute('SELECT body FROM reviews WHERE operation_id=?',(args['operationId'],)).fetchone()
            if review and json.loads(review[0])['disposition']=='false_positive':raise ValueError('false-positive review requires explicit re-review before verification')
            result=json.loads(row[3])
            if not complete_evidence(result) or not result.get('observations'):raise ValueError('no validated observations to verify')
            db.execute('UPDATE operations SET verified=1 WHERE key=? AND id=?',(key,args['operationId']))
        self.audit({'action':'lab.observation.verified','identityHash':key,'operationId':args['operationId']})
        return {'verified':True,'evidenceId':result['evidenceId'],'observations':result['observations'],'vulnerabilityAsserted':False}

    def review(self,key,args):
        exact(args,['operationId','disposition','severity','confidence','note'])
        if args['disposition'] not in ['confirmed_observation','false_positive','needs_review'] or args['severity'] not in ['info','low','medium','high','critical'] or args['confidence'] not in ['low','medium','high']:raise ValueError('invalid manual review classification')
        if not isinstance(args['note'],str) or not 8<=len(args['note'])<=1000:raise ValueError('manual review rationale required')
        with self.db() as db:
            body,row,_=self.operation(db,key,args['operationId'],active=False)
            if row[1]!='complete' or not row[3]:raise ValueError('only complete persisted evidence can be reviewed')
            result=json.loads(row[3])
            if not result.get('observations') or not complete_evidence(result):raise ValueError('complete evidence required')
            review={**args,'note':execution.redact(args['note']),'reviewedAt':time.time(),'identityHash':key,'evidenceId':result['evidenceId'],'vulnerabilityAsserted':False}
            db.execute('INSERT INTO reviews VALUES(?,?) ON CONFLICT(operation_id) DO UPDATE SET body=excluded.body',(args['operationId'],json.dumps(review)))
            db.execute('UPDATE operations SET verified=? WHERE key=? AND id=?',(int(args['disposition']=='confirmed_observation'),key,args['operationId']))
        self.audit({'action':'lab.reviewed','identityHash':key,**review})
        return review

    def review_finding(self,key,args):
        exact(args,['findingId','disposition','severity','confidence','note'])
        if args['disposition'] not in ['confirmed_observation','false_positive','needs_review'] or args['severity'] not in ['info','low','medium','high','critical'] or args['confidence'] not in ['low','medium','high']:raise ValueError('invalid finding review')
        if not isinstance(args['note'],str) or not 8<=len(args['note'])<=1000:raise ValueError('manual rationale required')
        findings=self.status(key)['analysis']['findings']
        finding=next((item for item in findings if item['id']==args['findingId']),None)
        if not finding:raise ValueError('intact evidence-backed finding not found in this assessment')
        review={**args,'note':execution.redact(args['note']),'identityHash':key,'reviewedAt':time.time(),'evidenceIds':finding['evidenceIds'],'vulnerabilityConfirmed':False}
        with self.db() as db:db.execute('INSERT INTO finding_reviews VALUES(?,?,?) ON CONFLICT(key,finding_id) DO UPDATE SET body=excluded.body',(key,args['findingId'],json.dumps(review)))
        self.audit({'action':'lab.finding.reviewed',**review})
        return review

    def plan(self,key,action,args):
        with self.db() as db:
            # Expiry blocks new inference/execution, not recording an already
            # reserved plan's outcome after the browser or lease has expired.
            self._scope(db,key,active=action=='begin')
            if action=='begin':
                if self.model_busy() or db.execute("SELECT count(*) FROM plans WHERE key=? AND status='running'",(key,)).fetchone()[0]:raise ValueError('inference already running; retry after cancellation or completion')
                if db.execute('SELECT count(*) FROM plans WHERE key=?',(key,)).fetchone()[0]>=min(16,self._scope(db,key).get('maxOperations',16)):raise ValueError('assessment inference budget exhausted')
                pid=uuid.uuid4().hex;db.execute('INSERT INTO plans VALUES(?,?,?,?,?)',(pid,key,'{}','running',time.time()));return {'planId':pid}
            exact(args,['planId','data','status'])
            if args['status']not in ['complete','failed'] or not isinstance(args['data'],dict) or len(json.dumps(args['data']))>12000:raise ValueError('invalid plan result')
            n=db.execute("UPDATE plans SET body=?,status=? WHERE key=? AND id=? AND status='running'",(json.dumps(args['data']),args['status'],key,args['planId'])).rowcount
            if n!=1:raise ValueError('plan reservation missing or already consumed')
        self.audit({'action':'lab.plan.recorded','identityHash':key,'planId':args['planId'],'status':args['status']})
        return {'recorded':True}

    def call(self,name,args,request_id=None):
        try:return self._call(name,args,request_id)
        except (ValueError,OSError,TypeError,KeyError,sqlite3.Error) as error:
            self.audit({'action':'lab.denied','method':name,'reason':execution.redact(str(error))[:200]})
            if not isinstance(error,ValueError):raise ValueError('operation unavailable or invalid; denial audited')from None
            raise

    def _call(self,name,args,request_id=None):
        exact(args,['identity'],['scope','proposal','operationId','fingerprint','data','planId','status','disposition','severity','confidence','note','scopeId','findingId','action','payload','artifactId','domain','platform','excludedAssets'])
        key=identity(args['identity']);rest={k:v for k,v in args.items()if k!='identity'}
        if name not in CONTRACTS:raise ValueError('unsupported lab registry method')
        exact(rest,CONTRACTS[name])
        if name=='lab_resolve':
            result=assessment_scope.resolve_target(rest['domain'],rest['platform'],rest['excludedAssets'])
            self.audit({'action':'lab.target.resolved','identityHash':key,'domain':result['domain'],'targetIp':result['targetIp']})
            return result
        if name=='lab_web_import':return self.web_import(key,rest['payload'])
        if name=='lab_web_review':return self.web_review(key,rest['payload'])
        if name=='lab_web_artifact':return self.web_artifact(key,rest['artifactId'])
        if name=='lab_assessment_control':return self.assessment_control(key,rest)
        if name=='lab_dispatch':return self.dispatch_authorized(key,rest,request_id)
        if name=='lab_recover':return self.recover(key,rest)
        if name=='lab_review_finding':return self.review_finding(key,rest)
        if name=='lab_revoke':return self.revoke(key,rest)
        if name=='lab_status':return self.status(key)
        if name=='lab_result':
            exact(rest,['operationId'])
            with self.db() as db:
                row=db.execute('SELECT body,status,result,verified,cancel_requested FROM operations WHERE key=? AND id=?',(key,rest['operationId'])).fetchone()
                if not row:raise ValueError('operation not found in this assessment')
                return {**json.loads(row[0]),'id':rest['operationId'],'status':row[1],'result':json.loads(row[2]) if row[2] else None,'verified':bool(row[3]),'cancelRequested':bool(row[4]),'evidenceIntegrityValid':bool(row[2] and complete_evidence(json.loads(row[2]))),'recovery':self.recovery_state(db,key,rest['operationId']) if row[1] in ['needs_review','interrupted'] else None}
        if name=='lab_register':
            exact(rest,['scope']);return self.register(key,rest['scope'])
        if name=='lab_propose':
            exact(rest,['proposal']);return self.propose(key,rest['proposal'])
        if name=='lab_approve':return self.approve(key,rest)
        if name=='lab_execute':return self.execute(key,rest,request_id)
        if name=='lab_cancel':return self.cancel(key,rest['operationId'])
        if name=='lab_review':return self.review(key,rest)
        if name=='lab_verify':return self.verify(key,rest)
        if name=='lab_plan_begin':return self.plan(key,'begin',rest)
        if name=='lab_plan_finish':return self.plan(key,'finish',rest)
        raise ValueError('unsupported lab registry method')


def complete_evidence(result):
    checksum=result.get('evidenceChecksum')
    body={k:v for k,v in result.items() if k!='evidenceChecksum'}
    return bool(checksum and checksum==hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest())

def tool_version(tool):
    if tool=='lab_privileged':return 'HexBounty approved loopback capability adapter v1'
    if tool in ['lab_cli','lab_sqlmap']:return 'HexBounty reviewed CLI adapter 10.0'
    if tool=='lab_zap':
        import zap_runner
        return zap_runner.health(int(time.monotonic()/60))['version']
    if tool in web_scope.TOOLS:return 'HexBounty web adapter 9.0'
    return _tool_version(tool,int(time.monotonic()/60))

@functools.lru_cache(maxsize=64)
def _tool_version(tool,bucket):
    if tool=='lab_httpx' and BINARIES[tool]==str(artifacts.HTTPX):
        try:artifacts.content(BINARIES[tool]);return artifacts.VERSION
        except (ValueError,OSError):return 'unavailable'
    packages={'lab_feroxbuster':'feroxbuster','lab_ffuf':'ffuf','lab_naabu':'naabu','lab_whatweb':'whatweb','lab_nmap':'nmap','lab_curl':'curl','lab_openssl':'openssl','lab_nuclei':'nuclei','lab_dig':'bind9-dnsutils','lab_whois':'whois','lab_subfinder':'subfinder'}
    package=packages.get(tool)
    if not package:return 'unavailable'
    try:
        execution.protected('/usr/bin/dpkg-query')
        result=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${Version}','--',package],stdin=subprocess.DEVNULL,capture_output=True,timeout=1,env={'PATH':'/usr/bin:/bin','LANG':'C'})
        return result.stdout.decode(errors='replace').strip()[:100] if result.returncode==0 else 'unavailable'
    except (ValueError,OSError,subprocess.SubprocessError):return 'unavailable'

def observations(tool,out,scope,stderr='',exit_code=None):
    return analysis.observe(tool,out,scope,stderr,exit_code)

CONTRACTS={'lab_resolve':['domain','platform','excludedAssets'],'lab_web_import':['payload'],'lab_web_review':['payload'],'lab_web_artifact':['artifactId'],'lab_assessment_control':['action','planId','fingerprint'],'lab_dispatch':['operationId'],'lab_recover':['operationId','action','note'],'lab_review_finding':['findingId','disposition','severity','confidence','note'],'lab_revoke':['scopeId'],'lab_review':['operationId','disposition','severity','confidence','note'],'lab_status':[], 'lab_result':['operationId'], 'lab_register':['scope'], 'lab_propose':['proposal'], 'lab_approve':['operationId','fingerprint'], 'lab_execute':['operationId'], 'lab_cancel':['operationId'], 'lab_verify':['operationId'], 'lab_plan_begin':[], 'lab_plan_finish':['planId','data','status']}
METHODS=list(CONTRACTS)
FIELDS={'domain':{'type':'string','maxLength':253},'platform':{'type':'string','enum':sorted(assessment_scope.KINDS)},'excludedAssets':{'type':'array','items':{'type':'string','maxLength':253},'maxItems':256},'payload':{'type':'object'},'artifactId':{'type':'string','maxLength':64},'action':{'type':'string','enum':['inspect','close_unknown','bind_plan','approve_plan','pause','resume','cancel','finish','fail','recover_alternative']},'findingId':{'type':'string','maxLength':100},'scopeId':{'type':'string','maxLength':100},'disposition':{'type':'string','enum':['confirmed_observation','false_positive','needs_review']},'severity':{'type':'string','enum':['info','low','medium','high','critical']},'confidence':{'type':'string','enum':['low','medium','high']},'note':{'type':'string','maxLength':1000},'identity':{'type':'object','properties':{'tenant':{'type':'string'},'runId':{'type':'string'},'ownerId':{'type':'integer','minimum':1}},'required':['tenant','runId','ownerId'],'additionalProperties':False},'scope':{'type':'object'},'proposal':{'type':'object','properties':{'tool':{'type':'string','enum':list(BINARIES)},'ports':{'type':'array','items':{'type':'integer','minimum':1,'maximum':65535},'minItems':1,'maxItems':8},'port':{'type':'integer','minimum':1,'maximum':65535},'scheme':{'type':'string','enum':['http','https']},'mode':{'type':'string','enum':['headers','response']},'templateId':{'type':'string','enum':['http-observation-v1']},'path':{'type':'string','maxLength':200},'reuseExisting':{'type':'boolean'},'retryOf':{'type':'string','maxLength':100},'parameter':{'type':'string','maxLength':30},'profileId':{'type':'string','maxLength':50},'approvalId':{'type':'string','maxLength':32},'browserActionIds':{'type':'array','items':{'type':'string','maxLength':32},'minItems':1,'maxItems':8},'dependsOn':{'type':'array','items':{'type':'string'},'maxItems':4}},'required':['tool'],'additionalProperties':False},'operationId':{'type':'string','maxLength':100},'fingerprint':{'type':'string','maxLength':64},'planId':{'type':'string'},'data':{'type':'object'},'status':{'type':'string','enum':['complete','failed']}}
MCP_TOOLS=[{'name':n,'description':'Operator-scoped durable lab registry: '+n,'inputSchema':{'type':'object','properties':{k:FIELDS[k] for k in ['identity']+fields},'required':['identity']+fields,'additionalProperties':False}} for n,fields in CONTRACTS.items()]
