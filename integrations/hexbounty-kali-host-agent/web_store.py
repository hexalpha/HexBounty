"""Owner-bound website inputs, artifacts and finding review in the existing ledger."""
import base64
import hashlib
import json
from pathlib import Path
import re
import time
import execution
import web_scope
from web_engine import sanitize_import

class WebStore:
    def init_web(self,db):
        db.execute('CREATE TABLE IF NOT EXISTS web_requests(scope_id TEXT,request_id TEXT PRIMARY KEY,operation_id TEXT,body TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS browser_events(scope_id TEXT,operation_id TEXT,seq INTEGER,body TEXT,PRIMARY KEY(scope_id,operation_id,seq))')
        db.execute('CREATE TABLE IF NOT EXISTS browser_inference(scope_id TEXT PRIMARY KEY,used INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS lab_progress(scope_id TEXT PRIMARY KEY,body TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS browser_sessions(scope_id TEXT PRIMARY KEY,body TEXT NOT NULL,updated REAL NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS web_budget(scope_id TEXT PRIMARY KEY,used INTEGER NOT NULL,next_at REAL NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS web_inputs(scope_id TEXT PRIMARY KEY,headers TEXT NOT NULL,replay TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS web_artifacts(id TEXT PRIMARY KEY,key TEXT,scope_id TEXT,body TEXT NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS web_reviews(key TEXT,finding_id TEXT,body TEXT NOT NULL,PRIMARY KEY(key,finding_id))')
    def web_import(self,key,payload):
        if not isinstance(payload,dict) or set(payload)-{'sessionHeaders','har','requests'}:raise ValueError('unsupported website input')
        with self.db() as db:
            scope=self._scope(db,key)
            if not scope.get('webConfig'):raise ValueError('website scope required')
            if db.execute('SELECT 1 FROM operations WHERE scope_id=? LIMIT 1',(scope['scopeId'],)).fetchone():raise ValueError('configure private inputs before proposing operations; renew scope to change them')
            headers=payload.get('sessionHeaders',{})
            if not isinstance(headers,dict) or set(headers)-{'Cookie','Authorization'} or any(not isinstance(v,str) or not 1<=len(v)<=4096 or any(ord(c)<32 or ord(c)>126 for c in v) for v in headers.values()):raise ValueError('only bounded private Cookie/Authorization session headers accepted')
            replay=sanitize_import(payload['har'] if 'har'in payload else {'requests':payload['requests']},scope['webConfig']) if 'har'in payload or 'requests'in payload else []
            db.execute('INSERT INTO web_inputs VALUES(?,?,?) ON CONFLICT(scope_id) DO UPDATE SET headers=excluded.headers,replay=excluded.replay',(scope['scopeId'],json.dumps(headers),json.dumps(replay)))
        self.audit({'action':'web.inputs.configured','identityHash':key,'scopeId':scope['scopeId'],'sessionConfigured':bool(headers),'sanitizedRequests':len(replay)})
        return {'sessionConfigured':bool(headers),'sanitizedRequests':len(replay),'rawHarStored':False,'credentialsExposedToModel':False}
    def web_artifact(self,key,artifact_id):
        if not re.fullmatch('[a-f0-9]{64}',artifact_id):raise ValueError('invalid website artifact ID')
        with self.db() as db:row=db.execute('SELECT body FROM web_artifacts WHERE key=? AND id=?',(key,artifact_id)).fetchone()
        if not row:raise ValueError('website artifact not found for this owner/run')
        body=json.loads(row[0]);path=Path(body['path'])
        if path.parent!=self.path.parent/'web-evidence' or path.is_symlink() or path.stat().st_mode&0o077:raise ValueError('invalid private artifact')
        raw=path.read_bytes()
        if len(raw)>262144 or hashlib.sha256(raw).hexdigest()!=body['sha256'] or not raw.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('artifact integrity failed')
        return {'id':artifact_id,'sha256':body['sha256'],'contentType':'image/png','base64':base64.b64encode(raw).decode()}
    def web_summary(self,key,ops,scope):
        if not scope or not scope.get('webConfig'):return None
        findings={};requests={};pages={};artifacts={};completion=[];kali=[];browser_timeline=[];browser_plans=[]
        import lab
        for op in ops:
            result=op.get('result')or{}
            if op.get('scopeId')!=scope['scopeId'] or not lab.complete_evidence(result):continue
            data=result.get('web')or{}
            if not data:
                kali.extend({'tool':op['tool'],'operationId':op['id'],'evidenceId':result.get('evidenceId'),'observation':item} for item in result.get('observations',[]))
            for item in data.get('findings',[]):
                item={**item,'sourceTool':op['tool'],'operationId':op['id'],'executionEvidenceId':result.get('evidenceId')}
                if item['id']in findings:item['evidence']=list(dict.fromkeys(findings[item['id']]['evidence']+item['evidence']))
                findings[item['id']]=item
            for item in data.get('requests',[]):requests[item['id']]=item
            for item in data.get('pages',[]):pages[item['url']]=item
            for item in data.get('artifacts',[]):artifacts[item['id']]=item
            for observation in data.get('observations',[]):
                if observation.get('kind')=='web_browser':browser_timeline.extend({**item,'operationId':op['id']}for item in observation.get('data',{}).get('timeline',[]))
                if observation.get('kind')=='browser_ai_plan':browser_plans.append({**observation,'operationId':op['id']})
            completion.extend(o for o in data.get('observations',[]) if o.get('kind')=='lab_completion')
        with self.db() as db:
            for fid,raw in db.execute('SELECT finding_id,body FROM web_reviews WHERE key=?',(key,)):
                if fid in findings:findings[fid].update(json.loads(raw))
            for aid,body in db.execute('SELECT id,body FROM web_artifacts WHERE key=? AND scope_id=? ORDER BY rowid',(key,scope['scopeId'])):
                meta=json.loads(body)
                artifacts[aid]={'id':aid,'sha256':meta['sha256'],'bytes':meta.get('bytes',0),'contentType':'image/png','operationId':meta.get('operationId'),'capturedAt':meta.get('capturedAt')}
            for rid,body in db.execute('SELECT request_id,body FROM web_requests WHERE scope_id=? ORDER BY rowid',(scope['scopeId'],)):requests[rid]=json.loads(body)
            events=db.execute('SELECT operation_id,seq,body FROM browser_events WHERE scope_id=? ORDER BY rowid',(scope['scopeId'],)).fetchall()
            inference=db.execute('SELECT used FROM browser_inference WHERE scope_id=?',(scope['scopeId'],)).fetchone()
            budget=db.execute('SELECT used FROM web_budget WHERE scope_id=?',(scope['scopeId'],)).fetchone();inputs=db.execute('SELECT headers,replay FROM web_inputs WHERE scope_id=?',(scope['scopeId'],)).fetchone()
        if events:browser_timeline=[{**json.loads(row[2]),'operationId':row[0],'sequence':row[1]}for row in events]
        from lab_catalogue import CATALOGUE
        return {'browserInferenceBudget':{'used':inference[0]if inference else 0,'limit':3,'contextTokensPerRequest':2048,'outputTokensPerRequest':256},'catalogue':CATALOGUE,'browserTimeline':browser_timeline[-40:],'browserPlans':browser_plans[-4:],'kaliObservations':kali[:64],'configuration':scope['webConfig'],'requests':list(requests.values()),'pages':list(pages.values()),'findings':list(findings.values()),'artifacts':list(artifacts.values()),'completion':completion,'requestBudget':{'used':budget[0] if budget else 0,'limit':scope['webConfig']['maxRequests']},'sessionConfigured':bool(inputs and json.loads(inputs[0])),'importedRequests':len(json.loads(inputs[1])) if inputs else 0,'testRegistry':web_scope.TESTS,'browserPolicy':{'offlineDOM':not scope['webConfig'].get('browser',{}).get('enabled',False),'targetJavaScriptEnabled':bool(scope['webConfig'].get('browser',{}).get('enabled')),'networkDeniedByKernel':True,'manualLogin':'Operator may use their own browser and import only a permitted session; credentials never enter model context.'}}
    def web_review(self,key,payload):
        required={'findingId','status','note','positiveEvidenceIds','negativeEvidenceIds'}
        if not isinstance(payload,dict) or set(payload)!=required or payload['status']not in ['UNDER_REVIEW','VERIFIED','FALSE_POSITIVE','INCONCLUSIVE'] or not isinstance(payload['note'],str) or not 12<=len(payload['note'])<=1000:raise ValueError('bounded analyst review and valid lifecycle state required')
        state=self.status(key)['web'];item=next((f for f in state['findings'] if f['id']==payload['findingId']),None) if state else None
        if not item:raise ValueError('intact website finding not found')
        if item['verificationStatus']=='POTENTIAL' and payload['status']!='UNDER_REVIEW':raise ValueError('move potential finding under review before classification')
        known={r['id'] for r in state['requests']}
        for field in ['positiveEvidenceIds','negativeEvidenceIds']:
            if not isinstance(payload[field],list) or len(payload[field])>4 or any(not isinstance(i,str) or i not in known for i in payload[field]):raise ValueError('review controls must reference actual owned HTTP evidence')
        if payload['status']=='VERIFIED':
            if not payload['positiveEvidenceIds']:raise ValueError('positive evidence required')
            if item['category'] in ['idor','xss','sqli','csrf','ssrf','api_auth'] and (not payload['negativeEvidenceIds'] or set(payload['positiveEvidenceIds'])&set(payload['negativeEvidenceIds'])):raise ValueError('distinct positive and negative controls required for vulnerability verification')
        review={'verificationStatus':payload['status'],'analystNote':execution.redact(payload['note']),'positiveEvidenceIds':payload['positiveEvidenceIds'],'negativeEvidenceIds':payload['negativeEvidenceIds'],'reviewedAt':time.time(),'vulnerabilityAsserted':payload['status']=='VERIFIED'}
        with self.db() as db:db.execute('INSERT INTO web_reviews VALUES(?,?,?) ON CONFLICT(key,finding_id) DO UPDATE SET body=excluded.body',(key,item['id'],json.dumps(review)))
        self.audit({'action':'web.finding.reviewed','identityHash':key,'findingId':item['id'],'verificationStatus':review['verificationStatus']});return review
