#!/usr/bin/env python3
"""Read-only local claim/approval audit. Does not resolve DNS or dispatch tools."""
import collections
import json
import os
from pathlib import Path
import sqlite3
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
import process_state


def main():
    root=Path.home()/'.config/hexbounty/kali-host-agent'
    events=[json.loads(line) for line in (root/'audit.jsonl').read_text().splitlines()]
    starts=collections.Counter(e.get('operationId') for e in events if e.get('action')=='lab.started')
    reviews=[];retries=[]
    with sqlite3.connect('file:'+str(root/'labs/registry.sqlite')+'?mode=ro',uri=True) as db:
        rows={r[0]:r for r in db.execute('SELECT id,key,body,status,result,approved_until FROM operations')}
        for oid,key,body,status,result,approval in rows.values():
            body=json.loads(body);assert starts[oid]<=1,('duplicate dispatch',oid)
            if status in ['needs_review','interrupted']:
                receipt=db.execute('SELECT body FROM process_receipts WHERE operation_id=?',(oid,)).fetchone()
                resolution=db.execute('SELECT body FROM recoveries WHERE operation_id=?',(oid,)).fetchone()
                assert status=='interrupted' and resolution and approval is None,('unresolved interruption',oid)
                resolution=json.loads(resolution[0]);assert resolution['outcome']=='unknown' and resolution['automaticRedispatchAllowed']is False
                process=process_state.inspect(json.loads(receipt[0]) if receipt else None);assert process['state']!='alive'
                reviews.append({'operationId':oid,'status':status,'outcome':resolution['outcome'],'process':process,'dispatchCount':starts[oid],'approvalCleared':True,'reviewedAt':resolution['reviewedAt']})
            parent=body['arguments'].get('retryOf')
            if parent:
                assert parent in rows and rows[parent][1]==key and rows[parent][3]=='interrupted'
                approved=[i for i,e in enumerate(events) if e.get('action')=='lab.approved' and e.get('operationId')==oid and e.get('fingerprint')==body['fingerprint']]
                dispatched=[i for i,e in enumerate(events) if e.get('action')=='lab.started' and e.get('operationId')==oid]
                closed=[i for i,e in enumerate(events) if e.get('action')=='lab.recovery.close_unknown' and e.get('operationId')==parent]
                assert not dispatched or approved and closed and min(closed)<min(approved)<min(dispatched)
                retries.append({'operationId':oid,'retryOf':parent,'status':status,'dispatchCount':starts[oid],'freshApprovalBeforeDispatch':bool(approved)})
    result={'readOnly':True,'operationsAudited':len(rows),'duplicateDispatches':0,'openInterruptedReviews':0,'closedUnknownReviews':reviews,'explicitRetries':retries,'unreviewedRetries':0}
    dest=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/release-evidence')));(dest/'interruption-audit.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'operationsAudited':len(rows),'closedUnknownReviews':len(reviews),'explicitRetries':len(retries),'duplicateDispatches':0,'unreviewedRetries':0}))

if __name__=='__main__':main()
