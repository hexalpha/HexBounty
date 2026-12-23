"""Reviewed objective adapters. Configuration and observed success never grant scope."""
import json,re,time
from urllib.parse import urlsplit,parse_qs
import web_scope
from pathlib import Path
CATALOGUE=json.loads((Path(__file__).parents[2]/'backend/pkg/server/services/web_lab_catalogue.json').read_text())
MARKER='hexbounty-owned-v9-marker'
PAYLOAD="<svg onload=\"document.documentElement.dataset.hexVerified='"+MARKER+"'\"></svg>"

def validate(config):
 cid=config.get('challengeId');entry=CATALOGUE.get(cid)
 if not entry:raise ValueError('select a reviewed owned lab catalogue objective')
 options=config.get('labOptions',{})
 if not isinstance(options,dict)or set(options)-{'lesson','assignment'}:raise ValueError('unsupported lab options')
 if entry['adapter']=='webgoat' and any(not isinstance(options.get(k),str)or not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,79}',options[k])for k in ['lesson','assignment']):raise ValueError('exact WebGoat lesson and assignment names required')
 return entry

def endpoint(engine):
 config=engine.client.config;entry=validate(config);root=web_scope.origin_url(config['url'])
 return root+('/api/Challenges' if entry['adapter']=='juice' else '/WebGoat/service/lessonoverview.mvc/'+config['labOptions']['lesson'])

def read(engine):
 record,body=engine.client.fetch(endpoint(engine));entry=validate(engine.client.config);solved=None
 if record.get('status')==200 and not record.get('truncated'):
  try:
   data=json.loads(body)
   if entry['adapter']=='juice':
    rows=data.get('data',[])if isinstance(data,dict)else [];matches=[r for r in rows if isinstance(r,dict)and r.get('key')=='scoreBoardChallenge']
   else:
    matches=[r for r in data if isinstance(r,dict)and isinstance(r.get('assignment'),dict)and r['assignment'].get('name')==engine.client.config['labOptions']['assignment']]if isinstance(data,list)else []
   if len(matches)==1 and type(matches[0].get('solved'))is bool:solved=matches[0]['solved']
  except (ValueError,TypeError):pass
 return {'evidenceId':record['id'],'solved':solved,'status':record.get('status')}

def baseline(engine):
 config=engine.client.config
 if config['workflow']!='TRAINING' or validate(config)['adapter']not in ['juice','webgoat']:return
 with engine.client.db()as db:row=db.execute('SELECT body FROM lab_progress WHERE scope_id=?',(engine.client.scope_id,)).fetchone()
 if row:return
 value=read(engine)
 with engine.client.db()as db:db.execute('INSERT OR IGNORE INTO lab_progress VALUES(?,?)',(engine.client.scope_id,json.dumps({'baseline':value,'attempts':[]})))
 engine.observations.append({'kind':'lab_baseline','challengeId':config['challengeId'],**value})

def verify(engine):
 config=engine.client.config;entry=validate(config)
 if entry['adapter']in ['juice','webgoat']:
  with engine.client.db()as db:row=db.execute('SELECT body FROM lab_progress WHERE scope_id=?',(engine.client.scope_id,)).fetchone()
  progress=json.loads(row[0])if row else {};before=progress.get('baseline',{});after=read(engine);verified=before.get('solved')is False and after.get('solved')is True
  result={'kind':'lab_completion','challengeId':config['challengeId'],'verified':verified,'negativeControl':before.get('evidenceId'),'positiveControl':after['evidenceId'],'successIndicator':'Observed exact assignment transition false to true'if verified else 'No independently observed completion transition','verification':'verified_owned_lab_condition'if verified else 'inconclusive','solution':'The approved objective was initially unsolved and later reported solved by the application-specific read-only status adapter.'if verified else 'Already-solved, missing, malformed or still-unsolved state does not establish a new solution. No progress was modified.'}
  engine.observations.append(result);progress.setdefault('attempts',[]).append({'at':time.time(),**result})
  with engine.client.db()as db:db.execute('INSERT INTO lab_progress VALUES(?,?) ON CONFLICT(scope_id) DO UPDATE SET body=excluded.body',(engine.client.scope_id,json.dumps(progress)))
  return engine.result()
 raise ValueError('this objective is verified by actual interactive browser controls')

def browser_completion(engine,data):
 config=engine.client.config
 if config['workflow']!='TRAINING' or validate(config)['adapter']!='dom':return
 timeline=data.get('timeline',[]);initial=timeline[0].get('dom',{}).get('objectiveSignal')if timeline else None;positive=next((t for t in timeline[1:]if t.get('status')=='complete'and t.get('dom',{}).get('objectiveSignal')==MARKER),None)
 # The reviewed marker must actually have travelled in the selected lab input.
 request=next((r for r in engine.client.requests if PAYLOAD in parse_qs(urlsplit(r['url']).query).get('name',[])),None)
 # Export URLs intentionally redact values; broker records only this boolean internally.
 sent=getattr(engine.client,'owned_marker_sent',False)
 verified=initial is None and positive is not None and sent and len(engine.client.requests)>=2
 control=engine.client.requests[0]['id']if engine.client.requests else None;evidence=getattr(engine.client,'owned_marker_evidence',None)
 result={'kind':'lab_completion','challengeId':config['challengeId'],'verified':verified,'negativeControl':control,'positiveControl':evidence,'successIndicator':'Actual Playwright DOM marker absent in control and present after approved reflected SVG marker'if verified else 'No contrasting DOM execution marker','verification':'verified_owned_lab_condition'if verified else 'inconclusive','solution':'The approved reflected input executed the harmless SVG event and changed only the browser DOM marker. The initial document lacked that marker. No data extraction or persistent action occurred.'if verified else 'The control and browser observations did not prove execution; the challenge remains unsolved.'}
 engine.observations.append(result)
 if verified:engine.finding('xss',config['url'],'Owned reflected input executed a harmless DOM marker',[control,evidence],'medium','high','VERIFIED',[{'negativeDOMSignal':initial},{'positiveDOMSignal':MARKER}])
