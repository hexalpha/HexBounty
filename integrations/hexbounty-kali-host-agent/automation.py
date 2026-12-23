"""Durable operator delegation. Model plans are data, never authorization."""
import hashlib
import json
import ipaddress
import subprocess
import time
import execution

MODES={'MANUAL','ASSISTED','AUTONOMOUS'}


def normalize_scope(args):
    args={**args}
    if 'executionMode' in args and args['executionMode'] not in MODES:raise ValueError('invalid assessment execution mode')
    if args.get('initialAuthorization')is True:
        if args['platform'] not in ['LOCAL_LAB','OWNED_REMOTE_LAB','AUTHORIZED_BUG_BOUNTY','PRIVATE_ASSESSMENT']:raise ValueError('delegation requires an owned or explicitly authorized assessment type')
        for field in ['assignmentConfirmed','aiAuthorized','providerRulesConfirmed']:
            if field in args and args[field] is not True:raise ValueError('conflicting operator restriction')
            args[field]=True
        now=time.time()
        if 'expiresAt' not in args:args['expiresAt']=now+3600
        if not args.get('startsAt'):args['startsAt']=now-1
        if not args.get('machine'):args['machine']='Operator-authorized assessment'
        if not args.get('permissionReference'):args['permissionReference']='operator:initial-assessment-authorization'
        if not args.get('declaration'):args['declaration']='The operator explicitly authorizes these exact targets, methods and limits, including applicable provider requirements.'
        args.setdefault('executionMode','MANUAL')
        args.setdefault('targetDomain','');args.setdefault('paths',['/']);args.setdefault('maxOperations',8)
        if not args.get('vpnInterface'):
            if args['platform']=='LOCAL_LAB':args['vpnInterface']='lo'
            else:
                ip=str(ipaddress.IPv4Address(args['targetIp']));execution.protected('/usr/bin/ip')
                route=subprocess.run(['/usr/bin/ip','-j','route','get',ip],capture_output=True,timeout=2,check=True,env={'PATH':'/usr/bin:/bin','LANG':'C'})
                args['vpnInterface']=json.loads(route.stdout)[0]['dev']
    elif args.get('executionMode') in ['ASSISTED','AUTONOMOUS']:raise ValueError('initial operator authorization is required for delegation')
    return args


class Delegation:
    def automation_state(self,key):
        with self.db() as db:row=db.execute('SELECT body FROM automation WHERE key=?',(key,)).fetchone()
        return json.loads(row[0]) if row else None

    def set_automation(self,db,key,value):
        value={**value,'updatedAt':time.time()}
        db.execute('INSERT INTO automation VALUES(?,?) ON CONFLICT(key) DO UPDATE SET body=excluded.body',(key,json.dumps(value)))
        return value

    def assessment_control(self,key,args):
        action=args['action'];plan_id=args.get('planId','');fingerprint=args.get('fingerprint','')
        with self.db() as db:
            scope=self._scope(db,key,active=action not in ['cancel','fail','finish'])
            row=db.execute('SELECT body FROM automation WHERE key=?',(key,)).fetchone()
            if not row:raise ValueError('initial operator authorization not registered')
            state=json.loads(row[0])
            if state['scopeId']!=scope['scopeId']:raise ValueError('delegation belongs to replaced scope')
            if plan_id and action in ['pause','resume','cancel','finish','fail','recover_alternative'] and state.get('planId')!=plan_id:raise ValueError('stale assessment controller cannot change a replacement plan')
            if action=='bind_plan':
                if state['mode']=='MANUAL':raise ValueError('manual mode launches individual actions')
                if state['status'] not in ['ready','complete']:raise ValueError('active, cancelled or failed delegation cannot bind a replacement plan; fresh operator authorization required')
                plan=db.execute("SELECT body FROM plans WHERE key=? AND id=? AND status='complete'",(key,plan_id)).fetchone()
                if not plan:raise ValueError('complete owned plan required')
                data=json.loads(plan[0]);steps=[]
                if data.get('error') or data.get('proposalError'):raise ValueError('failed plan cannot authorize execution')
                for op in data.get('proposals',[]):
                    actual=db.execute('SELECT body,status,scope_id FROM operations WHERE key=? AND id=?',(key,op['id'])).fetchone()
                    if not actual or actual[2]!=scope['scopeId'] or actual[1] in ['needs_review','interrupted']:raise ValueError('plan contains uncertain or foreign operation')
                    body=json.loads(actual[0])
                    if state.get('alternativeRecovery'):
                        attempted=[json.loads(r[0])['tool']for r in db.execute("SELECT body FROM operations WHERE key=? AND scope_id=? AND status NOT IN ('proposed','approved')",(key,scope['scopeId'])).fetchall()]
                        if body['tool']in attempted:raise ValueError('read-only failure recovery cannot repeat an attempted tool')
                    steps.append({'id':op['id'],'fingerprint':body['fingerprint'],'dependsOn':body.get('dependsOn',[])})
                if not steps or len(steps)>4 or len({op['id'] for op in steps})!=len(steps):raise ValueError('one to four distinct plan operations required')
                digest=hashlib.sha256(json.dumps({'scopeId':scope['scopeId'],'steps':steps},sort_keys=True).encode()).hexdigest()
                state.update(planId=plan_id,steps=steps,planFingerprint=digest,status='running' if state['mode']=='AUTONOMOUS' else 'awaiting_plan_approval',error=None,alternativeRecovery=False)
            elif action=='recover_alternative':
                if state['mode']!='AUTONOMOUS'or state['status']!='failed'or not state.get('steps'):raise ValueError('a failed autonomous read-only plan is required')
                failed=False
                for step in state['steps']:
                    row=db.execute('SELECT body,status,result FROM operations WHERE key=? AND id=?',(key,step['id'])).fetchone()
                    if not row:raise ValueError('missing operation evidence')
                    body=json.loads(row[0]);result=json.loads(row[2]or'{}')
                    if row[1]in ['proposed','approved']:continue
                    from lab import complete_evidence
                    if not complete_evidence(result):raise ValueError('failure receipt integrity is required')
                    if row[1]=='complete':continue
                    if row[1]!='failed'or body['tool']not in ['lab_curl','lab_openssl','lab_web','lab_zap','lab_nmap','lab_naabu','lab_httpx','lab_whatweb','lab_nuclei','lab_ffuf','lab_feroxbuster','lab_dig','lab_whois','lab_subfinder']or result.get('terminationReason')not in ['process_exit','timeout']or type(result.get('exitCode'))is not int or result['exitCode']==0:raise ValueError('uncertain, cancelled or privileged work cannot recover automatically')
                    failed=True
                if not failed:raise ValueError('no definite read-only failure')
                state.update(status='ready',steps=[],alternativeRecovery=True,error='Prior read-only failure retained; only unattempted scoped alternatives may be planned')
            elif action=='approve_plan':
                if state['mode']!='ASSISTED' or state['status']!='awaiting_plan_approval' or fingerprint!=state.get('planFingerprint') or plan_id!=state.get('planId'):raise ValueError('exact initial plan approval required')
                state.update(status='running',approvedPlanFingerprint=fingerprint)
            elif action=='pause':
                if state['status']!='running':raise ValueError('only an active assessment can pause')
                state['status']='paused'
            elif action=='resume':
                if state['status']!='paused':raise ValueError('only a paused assessment can resume')
                for step in state.get('steps',[]):
                    status=db.execute('SELECT status FROM operations WHERE key=? AND id=?',(key,step['id'])).fetchone()
                    if not status or status[0] in ['needs_review','interrupted','failed','blocked','cancelled']:raise ValueError('failed or uncertain work needs review; no automatic retry')
                state['status']='running'
            elif action in ['cancel','finish','fail']:
                if action=='finish':
                    import recon_report
                    checkpoint=recon_report.checkpoint(db,key,scope,create=True)
                    if checkpoint['required'] and checkpoint['status']!='ready':
                        raise ValueError('Reconnaissance checkpoint must be ready before completion')
                if action=='finish' and (state['status']!='running' or not state.get('steps') or not all(db.execute('SELECT status FROM operations WHERE key=? AND id=?',(key,s['id'])).fetchone()==('complete',) for s in state.get('steps',[]))):raise ValueError('all plan steps must complete before finish')
                if not (action=='fail' and state['status']in ['cancelled','complete']):state['status']={'cancel':'cancelled','finish':'complete','fail':'failed'}[action]
                if action=='cancel':
                    db.execute("UPDATE operations SET cancel_requested=1 WHERE key=? AND scope_id=? AND status IN ('proposed','approved','running','needs_review','interrupted')",(key,scope['scopeId']))
                    for (operation_id,) in db.execute("SELECT id FROM operations WHERE key=? AND scope_id=? AND status IN ('proposed','approved','running')",(key,scope['scopeId'])).fetchall():
                        db.execute("UPDATE operations SET status='cancelled' WHERE key=? AND id=? AND status IN ('proposed','approved')",(key,operation_id))
                        stop=self.active.get(operation_id)
                        if stop:stop.set()
                if action=='fail' and state['status']=='failed':state['error']='Assessment stopped on unavailable, failed or uncertain work; inspect retained evidence.'
            else:raise ValueError('unsupported assessment action')
            state=self.set_automation(db,key,state)
        self.audit({'action':'lab.assessment.'+action,'identityHash':key,'mode':state['mode'],'planId':state.get('planId'),'status':state['status'],'planFingerprint':state.get('planFingerprint')})
        return state

    def dispatch_authorized(self,key,args,request_id=None):
        oid=args['operationId']
        with self.db() as db:
            scope=self._scope(db,key);state=self.automation_state(key)
            if not state or state['scopeId']!=scope['scopeId']:raise ValueError('current operator delegation required')
            if state['status'] in ['paused','cancelled','failed']:raise ValueError('assessment is not accepting launches')
            body,row,_=self.operation(db,key,oid)
            if state['mode']!='MANUAL':
                if state['status']!='running' or not any(s['id']==oid and s['fingerprint']==body['fingerprint'] for s in state.get('steps',[])):raise ValueError('operation not in the authorized active plan')
                if state['mode']=='ASSISTED' and state.get('approvedPlanFingerprint')!=state.get('planFingerprint'):raise ValueError('operator plan approval missing')
            if row[1] in ['needs_review','interrupted']:raise ValueError('uncertain execution cannot resume automatically')
            if body['arguments'].get('retryOf') and state['mode']!='MANUAL':raise ValueError('explicit retries require operator launch')
            if row[1]=='proposed':
                db.execute("UPDATE operations SET status='approved',approved_until=? WHERE key=? AND id=?",(min(time.time()+300,scope['expiresAt']),key,oid))
                self.audit({'action':'lab.approved','identityHash':key,'operationId':oid,'fingerprint':body['fingerprint'],'origin':'operator_launch' if state['mode']=='MANUAL' else 'initial_'+state['mode'].lower()+'_authorization','scopeId':scope['scopeId'],'planFingerprint':state.get('planFingerprint')})
        return self.execute(key,{'operationId':oid},request_id)
