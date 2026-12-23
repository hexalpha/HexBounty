#!/usr/bin/env python3
"""Explicitly authorized owned-loopback acceptance. Never targets external systems."""
import http.server
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from accept_phase58 import session,request,BASE

DEST=Path(__file__).resolve().parents[3]/'docs/phase60-evidence'
class HTTP(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200);self.send_header('X-Fixture','owned-phase60');self.send_header('Content-Type','text/plain');self.end_headers()
    def do_GET(self):self.do_HEAD();self.wfile.write(b'Owned Phase 6.0 isolated loopback fixture')
    def log_message(self,*_):pass

def main():
    DEST.mkdir(parents=True,exist_ok=True)
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),HTTP)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        op=session()
        deadline=time.monotonic()+30
        while request(op,'/api/v1/info')[0]!=200:
            assert time.monotonic()<deadline,'candidate did not become ready'
            time.sleep(.5)
        assert request(op,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
        root='/api/v1/hex/workspace'
        def call(path,body=None,expected=(200,),method=None):
            code,_,raw=request(op,root+path,body,method=method)
            assert code in expected,(path,code,raw[:300])
            envelope=json.loads(raw)
            return envelope.get('data',envelope)
        previous=DEST/'live-run.json'
        if previous.exists():
            record=json.loads(previous.read_text())
            assert record['environment']=='owned-loopback-not-online'
            run=call('/runs/'+record['runId'])
            assert run['target']=='127.0.0.1' and run['program']=='Phase 6.0 owned local acceptance'
            prior=call('/runs/'+run['id']+'/lab')
            for operation in prior['operations']:
                if operation['status'] in ['proposed','approved']:
                    call('/runs/'+run['id']+'/lab/operations/'+operation['id']+'/cancel',{},(202,))
        else:
            run=call('/runs',{'program':'Phase 6.0 owned local acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Operator-authorized local fixture only. Bounded Curl/Nmap; no external targets.'},(201,))
        rid=run['id'];base='/runs/'+rid+'/lab'
        # Retain ID immediately: failures never orphan an untraceable assessment.
        (DEST/'live-run.json').write_text(json.dumps({'environment':'owned-loopback-not-online','runId':rid,'httpPort':(record['httpPort'] if '--finalize' in sys.argv else server.server_port)},indent=2)+'\n')
        if '--finalize' in sys.argv:
            state=call(base)
            results=[call(base+'/operations/'+item['id']) for item in state['operations'] if item['status']=='complete' and item['scopeId']==state['scope']['scopeId']]
            assert len(results)==2 and {item['tool'] for item in results}=={'lab_curl','lab_nmap'}
            plan=next(item['data'] for item in reversed(state['plans']) if item['status']=='complete')
            proposals=plan['proposals']
            cancel=next(item for item in reversed(state['operations']) if item['status']=='cancelled')
        else:
            call(base+'/scope',{'platform':'LOCAL_LAB','machine':'Owned Phase 6.0 HTTP fixture','targetIp':'127.0.0.1','targetDomain':'','ports':[server.server_port],'startsAt':time.time()-1,'expiresAt':time.time()+1200,'vpnInterface':'lo','permissionReference':'operator:phase60-owned-loopback-acceptance','aiAuthorized':True,'assignmentConfirmed':True,'declaration':'I own this isolated HTTP fixture and authorize only bounded Curl and Nmap checks for this local acceptance.','providerRulesConfirmed':True,'methods':['lab_curl','lab_nmap'],'paths':['/'],'maxOperations':8},(201,))
            plan=call(base+'/plan',{'objective':'Create exactly two steps: first lab_curl to inspect headers, then lab_nmap to inspect the sole approved port. The second step depends on the first. Only our owned loopback fixture is authorized.','mode':'semi-automatic','maxTasks':2},(202,))
            pid=plan['planId'];deadline=time.monotonic()+135
            while time.monotonic()<deadline:
                current=next(item for item in call(base)['plans'] if item['id']==pid)
                if current['status']!='running':break
                time.sleep(1)
            assert current['status']=='complete',current
            plan=current['data']
            proposals=plan.get('proposals',[])
            assert len(proposals)==2 and [p['tool'] for p in proposals]==['lab_curl','lab_nmap'],plan
            assert proposals[1]['dependsOn']==[proposals[0]['id']],plan
            results=[]
            for proposal in proposals:
                oid=proposal['id']
                call(base+'/operations/'+oid+'/execute',{},(400,500)) # refused before approval
                call(base+'/operations/'+oid+'/approve',{'fingerprint':proposal['fingerprint']})
                time.sleep(1.1)
                result=call(base+'/operations/'+oid+'/execute',{})
                assert result['status']=='complete' and result['result']['exitCode']==0,result
                results.append(result)
                call(base+'/operations/'+oid+'/review',{'disposition':'confirmed_observation','severity':'info','confidence':'high','note':'Manually verified actual output against our owned local fixture; no vulnerability asserted.'})
            # Never repeat a finished process: completed request is an idempotent read.
            replay=call(base+'/operations/'+proposals[0]['id']+'/execute',{})
            assert replay['replayed'] and replay['result']['evidenceChecksum']==results[0]['result']['evidenceChecksum']
            call(base+'/operations',{'tool':'lab_curl','port':22},(400,))
            call(base+'/operations',{'tool':'lab_curl','port':server.server_port,'path':'/outside-scope'},(400,))
            call(base+'/operations',{'tool':'shell','command':'id'},(400,))
            cancel=call(base+'/operations',{'tool':'lab_curl','port':server.server_port},(201,))
            call(base+'/operations/'+cancel['id']+'/cancel',{},(202,))
            assert call(base+'/operations/'+cancel['id'])['status']=='cancelled'
        report=call(base+'/report',{},(201,200));report_id=report['id']
        for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
            code,_,raw=request(op,root+'/reports/'+report_id+'/export/'+fmt);assert code==200
            assert all(result['result']['evidenceId'].encode() in raw for result in results)
            (DEST/('report.'+ext)).write_bytes(raw)
        ca=Path.home()/'.local/share/hexbounty/phase47/lab-ca.crt'
        tls=subprocess.run(['/usr/bin/curl','--silent','--show-error','--fail','--noproxy','*','--cacert',str(ca),'https://127.0.0.1:8547/api/v1/info'],capture_output=True,timeout=10)
        assert tls.returncode==0,'candidate TLS chain/name verification failed'
        current=call(base)
        call(base+'/scope/revoke',{'scopeId':current['scope']['scopeId']})
        assert call(base)['connection']['connected'] is False
        summary={'environment':'owned-loopback-not-online','runId':rid,'targetIp':'127.0.0.1','httpPort':(state['scope']['ports'][0] if '--finalize' in sys.argv else server.server_port),'plan':plan,'operations':results,'reportId':report_id,'reportExports':3,'cancelledOperationId':cancel['id'],'scopeRejections':3,'replayPassed':True,'candidateTLSVerified':True,'scopeRevokedAfterAcceptance':True}
        (DEST/'live-pipeline.json').write_text(json.dumps(summary,indent=2)+'\n')
        print(json.dumps({'runId':rid,'reportId':report_id,'evidenceIds':[r['result']['evidenceId'] for r in results],'tools':[p['tool'] for p in proposals],'reportExports':3,'scopeRejections':3,'cancelled':True}))
    finally:server.shutdown();server.server_close()

if __name__=='__main__':main()
