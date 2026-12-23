#!/usr/bin/env python3
"""Restart only the development app/agent; verify retained evidence without redispatch."""
import json
from pathlib import Path
import subprocess
import sys
import time
from accept_phase58 import request,session,BASE

DEST=Path(__file__).resolve().parents[3]/'docs/phase60-evidence'
def main():
    record=json.loads((DEST/'live-pipeline.json').read_text());rid=record['runId'];report=record['reportId']
    ids=[item['id'] for item in record['operations']]
    audit=Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl'
    def starts():
        counts={oid:0 for oid in ids}
        for line in audit.read_text().splitlines():
            event=json.loads(line)
            if event.get('action')=='lab.started' and event.get('operationId') in counts:counts[event['operationId']]+=1
        return counts
    before=starts();assert all(value==1 for value in before.values()),before
    if '--verify-only' not in sys.argv:
        subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
        subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase60.yml','restart','app'],check=True,capture_output=True)
    op=session();deadline=time.monotonic()+40
    while request(op,'/api/v1/info')[0]!=200:
        assert time.monotonic()<deadline;time.sleep(.5)
    assert request(op,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    root='/api/v1/hex/workspace'
    def get(path):
        code,_,raw=request(op,root+path);assert code==200,(path,code);return json.loads(raw)['data']
    for old in record['operations']:
        current=get('/runs/'+rid+'/lab/operations/'+old['id'])
        assert current['status']=='complete' and current['result']['evidenceChecksum']==old['result']['evidenceChecksum']
    state=get('/runs/'+rid+'/lab');assert not state['connection']['connected']
    assert get('/runs/'+rid)['status']=='complete'
    for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
        code,_,raw=request(op,root+'/reports/'+report+'/export/'+fmt);assert code==200
        assert raw==(DEST/('report.'+ext)).read_bytes()
    status=get('/assessment-status');assert status['database']=='connected' and status['authenticatedTLSMCP'] and status['hostAgent']
    assert status['queue']['running']==0 and status['queue']['queued']==0,status
    assert request(session(),root+'/assessment-status')[0] in (401,403)
    after=starts();assert before==after
    summary={'restartEvidencePreserved':len(ids),'exportsByteIdentical':3,'dispatchCounts':after,'scopeRemainsRevoked':True,'authenticatedTLSMCP':True,'unauthenticatedDenied':True,'health':status}
    (DEST/'restart.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))

if __name__=='__main__':main()
