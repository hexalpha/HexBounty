import http.server
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

import adapters
import analysis
import content_discovery
import lab


class FFUFTests(unittest.TestCase):
    def test_sealed_inputs_detect_tampering(self):
        with tempfile.TemporaryDirectory() as folder:
            path = content_discovery.wordlist(folder, ['/', '/api'])
            with content_discovery.inputs(['/usr/bin/ffuf', '-w', path]) as (argv, descriptors):
                self.assertEqual(len(descriptors), 1)
                self.assertEqual(Path(argv[2]).read_text(), '/\n/api\n')
                with self.assertRaises(OSError):
                    import os
                    os.write(descriptors[0], b'outside')
            Path(path).write_text('/outside\n')
            with self.assertRaises(ValueError):
                with content_discovery.inputs(['/usr/bin/ffuf', '-w', path]):pass

    def test_builder_and_parser_reject_scope_changes(self):
        scope = {'targetIp': '127.0.0.1', 'ports': [8080], 'paths': ['/']}
        with tempfile.TemporaryDirectory() as folder:
            for args in [{'tool':'lab_ffuf','port':8081}, {'tool':'lab_ffuf','wordlist':'/tmp/other'}, {'tool':'lab_ffuf','scheme':'https'}]:
                with self.subTest(args=args), self.assertRaises(ValueError):
                    adapters.build('lab_ffuf', scope, args, workspace=folder)
        rows = '\n'.join(json.dumps(row) for row in [
            {'url':'http://127.0.0.1:8080/','status':200},
            {'url':'http://127.0.0.1:8080/outside','status':200},
            {'url':'http://192.0.2.1:8080/','status':200},
        ])
        self.assertEqual(len(analysis.observe('lab_ffuf', rows, scope)), 1)

    def test_real_approved_paths_only_and_evidence(self):
        self.owned_paths('lab_ffuf')

    def test_real_feroxbuster_stays_on_approved_paths(self):
        self.owned_paths('lab_feroxbuster')

    def test_exhausted_shared_request_budget_blocks_discovery(self):
        self.owned_paths('lab_ffuf',exhaust=True)

    def owned_paths(self,tool,exhaust=False):
        requests = []
        class Fixture(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()
            def log_message(self, *args):pass
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture) as server, tempfile.TemporaryDirectory() as folder:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                engine = lab.Registry(Path(folder) / 'ledger.sqlite', lambda _:None)
                key = lab.identity({'tenant':'owned','runId':'ffuf','ownerId':1})
                scope = {'platform':'LOCAL_LAB','machine':'Owned FFUF fixture','targetIp':'127.0.0.1','targetDomain':'',
                    'ports':[server.server_port],'paths':['/','/api'],'methods':[tool],'startsAt':time.time()-1,'expiresAt':time.time()+90,
                    'vpnInterface':'lo','permissionReference':'owned:ffuf','declaration':'I own these two loopback paths and authorize bounded metadata checks on only these two paths.',
                    'providerRulesConfirmed':True,'maxOperations':1,'aiAuthorized':True,'assignmentConfirmed':True}
                scope['webConfig']={'url':f'http://127.0.0.1:{server.server_port}/','workflow':'ASSESSMENT',
                    'objective':'Inspect the two owned paths','pathPrefixes':['/','/api'],'maxPages':2,'maxRequests':30}
                engine.register(key, scope)
                op = engine.propose(key, {'tool':tool,'port':server.server_port})
                with self.assertRaises(ValueError):engine.execute(key, {'operationId':op['id']})
                self.assertEqual(requests, [])
                engine.approve(key, {'operationId':op['id'],'fingerprint':op['fingerprint']})
                if exhaust:
                    with engine.db() as db:db.execute('UPDATE web_budget SET used=30')
                    with self.assertRaisesRegex(ValueError,'request budget'):
                        engine.execute(key,{'operationId':op['id']})
                    self.assertEqual(requests,[])
                    return
                done = engine.execute(key, {'operationId':op['id']})
                self.assertEqual(done['status'], 'complete', done)
                self.assertEqual(set(requests), {'/', '/api'})
                self.assertLessEqual(len(requests),4)
                self.assertEqual(len(done['result']['observations']), 2)
                self.assertTrue(lab.complete_evidence(done['result']))
                with engine.db() as db:
                    self.assertEqual(db.execute('SELECT used FROM web_budget').fetchone()[0],4 if tool=='lab_feroxbuster' else 2)
                import os
                if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
                    output=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR'])/(tool+'.json')
                    output.parent.mkdir(parents=True,exist_ok=True)
                    output.write_text(json.dumps(done,indent=2)+'\n');output.chmod(0o600)
            finally:server.shutdown()
