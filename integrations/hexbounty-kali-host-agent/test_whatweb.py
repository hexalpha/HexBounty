import http.server
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

import adapters
import analysis
import lab


class WhatWebTests(unittest.TestCase):
    def test_builder_rejects_unapproved_ports_paths_and_flags(self):
        scope={'targetIp':'127.0.0.1','ports':[8080],'paths':['/']}
        for args in [{'tool':'lab_whatweb','port':8081},{'tool':'lab_whatweb','scheme':'https'}, {'tool':'lab_whatweb','plugins':'all'}]:
            with self.subTest(args=args),self.assertRaises(ValueError):
                adapters.build('lab_whatweb',scope,args)
        with self.assertRaises(ValueError):
            adapters.build('lab_whatweb',{**scope,'paths':['/private']},{'tool':'lab_whatweb'})

    def test_parser_rejects_other_targets_and_marks_observations(self):
        scope={'targetIp':'127.0.0.1','ports':[8080]}
        rows=[{'target':'http://127.0.0.1:8080/','http_status':200,'plugins':{'HTTPServer':{'string':['Fixture/1.0']}}}]
        observed=analysis.observe('lab_whatweb',json.dumps(rows),scope)
        self.assertEqual(observed[1]['value'],'Fixture/1.0')
        self.assertFalse(observed[0]['vulnerabilityAsserted'])
        for target in [None,42,[],{},'http://@127.0.0.1:8080/','http://outside.invalid:8080/','http://127.0.0.1:8081/','http://127.0.0.1:8080/private','http://user:password@127.0.0.1:8080/']:
            self.assertEqual(analysis.observe('lab_whatweb',json.dumps([{**rows[0],'target':target}]),scope),[])
        self.assertEqual(analysis.observe('lab_whatweb','invalid',scope),[])

    def test_real_owned_redirect_is_not_followed_and_evidence_survives_restart(self):
        self.owned_request(302)

    def test_real_owned_response_completes_with_durable_evidence(self):
        self.owned_request(200)

    def owned_request(self,status):
        requests=[]
        class Fixture(http.server.BaseHTTPRequestHandler):
            server_version='HexFixture/1.0'
            def do_GET(self):
                requests.append(self.path)
                self.send_response(status)
                self.send_header('Location','http://127.0.0.1:'+str(self.server.server_port)+'/excluded')
                self.send_header('Set-Cookie','session=fixture-secret')
                self.end_headers()
            def log_message(self,*args):pass
        with http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture)as server,tempfile.TemporaryDirectory()as folder:
            threading.Thread(target=server.serve_forever,daemon=True).start()
            try:
                engine=lab.Registry(Path(folder)/'registry.sqlite',lambda _:None)
                key=lab.identity({'tenant':'owned-local','runId':'whatweb','ownerId':1})
                scope={'platform':'LOCAL_LAB','machine':'Owned WhatWeb fixture','targetIp':'127.0.0.1','targetDomain':'',
                       'ports':[server.server_port],'startsAt':time.time()-1,'expiresAt':time.time()+60,'vpnInterface':'lo',
                       'permissionReference':'operator:owned-whatweb-fixture','aiAuthorized':True,'assignmentConfirmed':True,
                       'declaration':'I own this isolated loopback fixture and authorize one HTTP fingerprint request.',
                       'providerRulesConfirmed':True,'methods':['lab_whatweb'],'paths':['/'],'maxOperations':1}
                engine.register(key,scope)
                operation=engine.propose(key,{'tool':'lab_whatweb','port':server.server_port})
                with self.assertRaises(ValueError):engine.execute(key,{'operationId':operation['id']})
                self.assertEqual(requests,[])
                engine.approve(key,{'operationId':operation['id'],'fingerprint':operation['fingerprint']})
                done=engine.execute(key,{'operationId':operation['id']})
                self.assertEqual(done['status'],'blocked' if status==302 else 'complete',done)
                self.assertEqual(requests,['/'])
                self.assertTrue(lab.complete_evidence(done['result']))
                self.assertNotIn('fixture-secret',json.dumps(done))
                observations=analysis.observe('lab_whatweb',done['result']['stdout'],scope)
                self.assertEqual(observations[0]['status'],status)
                restored=lab.Registry(engine.path,lambda _:None).status(key)
                self.assertEqual(restored['operations'][0]['id'],operation['id'])
                self.assertTrue(restored['operations'][0]['evidenceIntegrityValid'])
                full=lab.Registry(engine.path,lambda _:None).call('lab_result',{'identity':{'tenant':'owned-local','runId':'whatweb','ownerId':1},'operationId':operation['id']})
                self.assertTrue(lab.complete_evidence(full['result']))
                import os
                if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
                    destination=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR'])/('lab_whatweb_'+str(status)+'.json')
                    destination.parent.mkdir(parents=True,exist_ok=True)
                    destination.write_text(json.dumps({'environment':'owned-loopback-fixture','requests':requests,'operation':done},indent=2)+'\n')
                    destination.chmod(0o600)
            finally:server.shutdown()
