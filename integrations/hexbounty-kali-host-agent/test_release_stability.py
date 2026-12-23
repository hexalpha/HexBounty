"""Fault injection only against owned disposable loopback fixtures."""
import json
import os
from pathlib import Path
import tempfile
import unittest
import lab
import owned_fixture

class NetworkLossTests(unittest.TestCase):
    def test_connection_loss_preserves_failed_evidence_and_single_dispatch(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture=owned_fixture.OwnedFixtures(folder)
            try:
                events=[];registry=lab.Registry(Path(folder)/'ledger.sqlite',events.append)
                key=lab.identity({'tenant':'stability-isolated','runId':'network-loss','ownerId':1});registry.register(key,fixture.scope())
                op=registry.propose(key,{'tool':'lab_curl','port':fixture.http.server_port,'path':'/disconnect'})
                registry.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
                result=registry.execute(key,{'operationId':op['id']});self.assertEqual(result['status'],'failed');self.assertTrue(lab.complete_evidence(result['result']))
                self.assertTrue(registry.execute(key,{'operationId':op['id']})['replayed'])
                self.assertEqual(sum(e['action']=='lab.started' for e in events),1);self.assertEqual(fixture.http.requests,['/disconnect'])
                with self.assertRaises(ValueError):registry.verify(key,{'operationId':op['id']})
                dest=os.environ.get('HEXB_STABILITY_HOST_EVIDENCE_DIR')
                if dest:
                    p=Path(dest);p.mkdir(parents=True,exist_ok=True);(p/'network-loss.json').write_text(json.dumps({'scope':'owned-loopback-fault-only','result':result,'dispatchCount':1},indent=2)+'\n')
            finally:fixture.close()
