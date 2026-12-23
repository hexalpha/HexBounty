#!/usr/bin/env python3
"""Candidate restart: compare actual persisted evidence, exports and old rows; no redispatch."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
from accept_phase58 import request,session,BASE
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/phase70-evidence')))
def main():
    records=json.loads((DEST/'delegated.json').read_text())['assessments']
    exports={item['reportId']:item['exports'] for item in json.loads((DEST/'all-report-exports.json').read_text())['reports']}
    records.extend(json.loads((DEST/'repeated/delegated.json').read_text())['assessments'])
    for name in ['recovery-first.json','recovery-second.json','recovery.json','parallel.json','followup.json','final-followup/followup.json']:
        record=json.loads((DEST/name).read_text())
        if record.get('cancelledOperation'):record['operations'].append(record['cancelledOperation'])
        record['exports']=exports[record['reportId']];records.append(record)
    subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
    subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase70.yml','restart','app'],capture_output=True,check=True)
    client=session();deadline=time.monotonic()+60
    while request(client,'/api/v1/info')[0]!=200:
        assert time.monotonic()<deadline;time.sleep(.5)
    assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    count=0
    for record in records:
        for old in record['operations']:
            code,_,raw=request(client,'/api/v1/hex/workspace/runs/'+record['runId']+'/lab/operations/'+old['id']);assert code==200
            current=json.loads(raw)['data'];assert current['result']['evidenceChecksum']==old['result']['evidenceChecksum'] and current['status']==old['status'];count+=1
        for fmt,export in record['exports'].items():
            code,_,raw=request(client,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt)
            assert code==200 and hashlib.sha256(raw).hexdigest()==export['sha256']
    audit=[json.loads(line) for line in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
    assert all(sum(e.get('action')=='lab.started' and e.get('operationId')==op['id'] for e in audit)==1 for record in records for op in record['operations'])
    snapshot=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase70-baseline.json').read_text())
    query="select json_build_object('reports',(select json_agg(t order by id) from phase47.hex_workspace_reports t),'runs',(select json_agg(t order by id) from phase47.hex_workspace_runs t));"
    current=json.loads(subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-db','sh','-c','psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"','sh',query]))
    assert all({row['id']:row for row in current[kind]}.get(old['id'])==old for kind in snapshot for old in snapshot[kind])
    result={'preservedBaseline':{k:len(v) for k,v in snapshot.items()},'currentTotals':{k:len(v) for k,v in current.items()},'evidenceChecksumsUnchanged':count,'exportsUnchanged':len(records)*3,'duplicateDispatches':0,'remote':'NOT RUN'}
    (DEST/'restart.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
