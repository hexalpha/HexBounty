#!/usr/bin/env python3
"""Candidate-only restart verification; never redispatches tools or touches Ollama."""
import json
import os
from pathlib import Path
import re
import subprocess
import time
from accept_phase58 import request,session,BASE

DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/phase62-evidence')))

def main():
    record=json.loads((DEST/'pipeline.json').read_text());rid=record['runId'];report_id=record['reportId']
    assert re.fullmatch('[a-f0-9]{32}',rid)
    ids=[op['id'] for op in record['operations']]+[record['cancelledOperation']['id'],record['interruptedOperationId']]
    audit=Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl'
    def dispatches():
        count={oid:0 for oid in ids};recovered=False
        for line in audit.read_text().splitlines():
            item=json.loads(line)
            if item.get('action')=='lab.started' and item.get('operationId')in count:count[item['operationId']]+=1
            if item.get('action')=='lab.recovered' and item.get('operationId')==record['interruptedOperationId']:recovered=True
        return count,recovered
    before,recovered=dispatches();assert all(value==1 for value in before.values()) and recovered
    subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
    subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase62.yml','restart','app'],capture_output=True,check=True)
    client=session();deadline=time.monotonic()+40
    while request(client,'/api/v1/info')[0]!=200:
        assert time.monotonic()<deadline;time.sleep(.5)
    assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    root='/api/v1/hex/workspace'
    def get(path):
        code,_,raw=request(client,root+path);assert code==200,(path,code);return json.loads(raw)['data']
    for old in record['operations']:
        current=get('/runs/'+rid+'/lab/operations/'+old['id'])
        assert current['status']==old['status'] and current['result']['evidenceChecksum']==old['result']['evidenceChecksum']
    assert get('/runs/'+rid+'/lab/operations/'+record['interruptedOperationId'])['status']=='interrupted'
    assert not get('/runs/'+rid+'/lab')['connection']['connected']
    for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
        code,_,raw=request(client,root+'/reports/'+report_id+'/export/'+fmt);assert code==200 and raw==(DEST/('report.'+ext)).read_bytes()
    health=get('/assessment-status');assert health['authenticatedTLSMCP'] and health['hostAgent'] and health['database']=='connected'
    assert health['queue']['running']==0 and health['queue']['queued']==0,health
    assert request(session(),root+'/assessment-status')[0] in [401,403]
    after,_=dispatches();assert before==after
    query="SELECT count(*) FROM phase47.hex_workspace_lab_findings WHERE run_id='"+rid+"';"
    count=int(subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-db','sh','-c','psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"','sh',query]))
    assert count==len(record['analysis']['findings']),(count,len(record['analysis']['findings']))
    baseline=os.environ.get('HEXB_ACCEPTANCE_BASELINE','phase62-baseline.json')
    if baseline not in ['phase62-baseline.json','release-baseline.json','reliability-baseline.json','stability-baseline.json']:raise ValueError('unsupported candidate baseline')
    snapshot=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence'/baseline).read_text())
    query="select json_build_object('reports',(select json_agg(t order by id) from phase47.hex_workspace_reports t),'runs',(select json_agg(t order by id) from phase47.hex_workspace_runs t));"
    current=json.loads(subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-db','sh','-c','psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"','sh',query]))
    assert all({row['id']:row for row in current[kind]}.get(old['id'])==old for kind in snapshot for old in snapshot[kind])
    summary={'postRestartChecksumsPreserved':len(record['operations']),'reportExportsByteIdentical':3,'dispatchCounts':after,'crashRecoveryAudited':recovered,'uncertainExecutionNotRedispatched':True,'scopeRevoked':True,'postgresFindings':count,'health':health,'baselineRowsUnchanged':{key:len(value) for key,value in snapshot.items()},'currentTotals':{key:len(value) for key,value in current.items()}}
    (DEST/'restart.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary))

if __name__=='__main__':main()
