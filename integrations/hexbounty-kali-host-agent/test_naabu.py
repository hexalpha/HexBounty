import http.server
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import adapters,analysis,lab

class NaabuTests(unittest.TestCase):
 def test_arguments_and_parser_are_scope_bound(self):
  scope={'targetIp':'127.0.0.1','ports':[8080]}
  for args in [{'tool':'lab_naabu','ports':[8081]},{'tool':'lab_naabu','ports':[True]},{'tool':'lab_naabu','ports':[8080,8080]},{'tool':'lab_naabu','nmap':'id'}]:
   with self.subTest(args=args),self.assertRaises(ValueError):adapters.build('lab_naabu',scope,args)
  rows='\n'.join(json.dumps(row)for row in [{'ip':'127.0.0.1','port':8080},{'ip':'192.0.2.1','port':8080},{'ip':'127.0.0.1','port':8081}])
  parsed=analysis.observe('lab_naabu',rows,scope)
  self.assertEqual(len(parsed),1);self.assertFalse(parsed[0]['vulnerabilityAsserted'])
 def test_owned_connect_scan_requires_approval_and_saves_evidence(self):
  with http.server.ThreadingHTTPServer(('127.0.0.1',0),http.server.BaseHTTPRequestHandler)as server,tempfile.TemporaryDirectory()as folder:
   engine=lab.Registry(Path(folder)/'ledger.sqlite',lambda _:None)
   key=lab.identity({'tenant':'owned','runId':'naabu','ownerId':1});port=server.server_port
   scope={'platform':'LOCAL_LAB','machine':'Owned Naabu fixture','targetIp':'127.0.0.1','targetDomain':'','ports':[port],'paths':['/'],'methods':['lab_naabu'],'startsAt':time.time()-1,'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'owned:naabu','declaration':'I own this loopback service and authorize a bounded TCP connect scan.','providerRulesConfirmed':True,'maxOperations':1,'aiAuthorized':True,'assignmentConfirmed':True}
   engine.register(key,scope);op=engine.propose(key,{'tool':'lab_naabu','ports':[port]})
   with self.assertRaises(ValueError):engine.execute(key,{'operationId':op['id']})
   engine.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
   done=engine.execute(key,{'operationId':op['id']})
   self.assertEqual(done['status'],'complete',done);self.assertTrue(lab.complete_evidence(done['result']))
   self.assertEqual(done['result']['observations'][0]['port'],port)
   import os
   if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
    destination=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR'])/'naabu.json';destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(done,indent=2)+'\n');destination.chmod(0o600)
