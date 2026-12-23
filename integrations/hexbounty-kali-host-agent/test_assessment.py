"""Isolated operator scopes: no external traffic or remote DNS lookups."""
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import adapters
import lab
import scope

class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.audit=[];self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.audit.append)
        self.key=lab.identity({'tenant':'owned','runId':'local-assessment','ownerId':1})
        self.scope={'platform':'LOCAL_LAB','machine':'Owned fixture','targetIp':'127.0.0.1','targetDomain':'','ports':[8080],'expiresAt':time.time()+300,'startsAt':time.time()-1,'vpnInterface':'lo','permissionReference':'operator:local-acceptance','aiAuthorized':True,'assignmentConfirmed':True,'declaration':'I own the isolated loopback fixture and authorize only these bounded checks.','providerRulesConfirmed':True,'methods':['lab_curl'],'paths':['/'],'maxOperations':4}
        self.engine.register(self.key,self.scope)
    def test_scope_rejections(self):
        for change in [{'platform':'LOCAL_LAB','targetIp':'10.0.0.1'},{'platform':'OWNED_REMOTE_LAB'},{'providerRulesConfirmed':False},{'declaration':''},{'startsAt':time.time()+10},{'methods':['shell']},{'paths':['/../admin']},{'maxOperations':17},{'targetIp':'169.254.169.254'},{'vpnInterface':'eth0;id'}]:
            with self.subTest(change=change),self.assertRaises(ValueError):self.engine.register(self.key,{**self.scope,**change})
    def test_remote_types_and_dns_rebinding(self):
        for kind in scope.KINDS-{'LOCAL_LAB'}:
            args={**self.scope,'platform':kind,'targetIp':'10.20.30.40','targetDomain':'owned.example','vpnInterface':'eth0'}
            with patch('scope.socket.getaddrinfo',return_value=[(2,1,6,'',('10.20.30.40',0))]):self.engine.register(self.key,args)
            with self.engine.db() as db:current=self.engine._scope(db,self.key)
            with patch('scope.socket.getaddrinfo',return_value=[(2,1,6,'',('10.20.30.41',0))]):self.assertFalse(self.engine.connection(current)['connected'])
    def test_dns_wildcard_url_and_mixed_addresses_rejected(self):
        for name in ['*.example.org','https://example.org','a..example.org','-bad.example.org','example.org/path']:
            with self.assertRaises(ValueError):scope.domain(name)
        with patch('scope.socket.getaddrinfo',return_value=[(2,1,6,'',('10.20.30.40',0)),(2,1,6,'',('10.20.30.41',0))]),self.assertRaises(ValueError):scope.pinned('owned.example','10.20.30.40')
    def test_methods_budgets_and_dependency_order(self):
        with self.assertRaises(ValueError):self.engine.propose(self.key,{'tool':'lab_nmap'})
        first=self.engine.propose(self.key,{'tool':'lab_curl'})
        second=self.engine.propose(self.key,{'tool':'lab_curl','dependsOn':[first['id']]})
        self.engine.approve(self.key,{'operationId':second['id'],'fingerprint':second['fingerprint']})
        with patch('lab.execution.run') as run,self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':second['id']})
        run.assert_not_called()
        with self.assertRaises(ValueError):self.engine.propose(self.key,{'tool':'lab_curl','dependsOn':['another-tenant-operation']})
        for _ in range(2):self.engine.propose(self.key,{'tool':'lab_curl'})
        with self.assertRaises(ValueError):self.engine.propose(self.key,{'tool':'lab_curl'})
    def test_review_restart_and_evidence(self):
        op=self.engine.propose(self.key,{'tool':'lab_curl'});self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        with patch('lab.execution.run',return_value={'stdout':'HTTP/1.1 200 OK\r\n','stderr':'','status':'complete','exitCode':0,'durationMs':1}):result=self.engine.execute(self.key,{'operationId':op['id']})
        self.assertTrue(result['result']['evidenceChecksum']);self.assertEqual(result['result']['invocation']['approvalFingerprint'],op['fingerprint'])
        args={'operationId':op['id'],'disposition':'false_positive','severity':'info','confidence':'high','note':'Actual response observed; no vulnerability demonstrated.'}
        self.engine.review(self.key,args)
        with self.assertRaises(ValueError):self.engine.verify(self.key,{'operationId':op['id']})
        corrupted=copy.deepcopy(result['result']);corrupted['stdout']='tampered';self.assertFalse(lab.complete_evidence(corrupted))
        restored=lab.Registry(self.engine.path,self.audit.append)
        state=restored.status(self.key);self.assertFalse(state['operations'][0]['verified']);self.assertEqual(state['operations'][0]['review']['disposition'],'false_positive')
        with self.assertRaises(ValueError):restored.review('different-tenant',args)
        restored.review(self.key,{**args,'disposition':'confirmed_observation'})
        self.assertTrue(restored.status(self.key)['operations'][0]['verified'])
    def test_reviewed_extension_flags(self):
        for tool in adapters.DESCRIPTORS:
            with self.subTest(tool=tool),self.assertRaises(ValueError):adapters.build(tool,self.scope,{'tool':tool,'shell':'id'})
        self.assertIn('+norecurse',adapters.build('lab_dig',self.scope,{'tool':'lab_dig'}))
        self.assertIn('--no-recursion',adapters.build('lab_whois',self.scope,{'tool':'lab_whois'}))
        with self.assertRaises(ValueError):adapters.build('lab_subfinder',{**self.scope,'targetDomain':'owned.example'},{'tool':'lab_subfinder'})
    def test_unavailable_httpx_collision(self):
        class Result:stdout=b'Python HTTPx';stderr=b''
        adapters._available.cache_clear()
        with patch('execution.run',return_value={'exitCode':0,'stdout':'Python HTTPx','stderr':''}),self.assertRaises(ValueError):adapters.build('lab_httpx',self.scope,{'tool':'lab_httpx'})
        adapters._available.cache_clear()

    def test_revoke_is_exact_and_blocks_pending_execution(self):
        state=self.engine.status(self.key);sid=state['scope']['scopeId']
        op=self.engine.propose(self.key,{'tool':'lab_curl'})
        self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        with self.assertRaises(ValueError):self.engine.revoke(self.key,{'scopeId':'stale-scope'})
        with self.assertRaises(ValueError):self.engine.revoke('different-tenant',{'scopeId':sid})
        self.engine.revoke(self.key,{'scopeId':sid})
        self.assertFalse(self.engine.status(self.key)['connection']['connected'])
        self.assertEqual(self.engine.status(self.key)['operations'][0]['status'],'cancelled')
        with self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':op['id']})

if __name__=='__main__':unittest.main()

class RealProtocolAdapterTests(unittest.TestCase):
    def test_owned_loopback_dns_and_whois(self):
        import socketserver
        import struct
        import threading
        class Fixture(socketserver.BaseRequestHandler):
            def handle(self):
                if self.server.protocol=='dns':
                    prefix=self.request.recv(2)
                    if len(prefix)!=2:return
                    size=struct.unpack('!H',prefix)[0];query=self.request.recv(size)
                    response=query[:2]+b'\x84\x03'+query[4:6]+b'\x00\x00\x00\x00\x00\x00'+query[12:]
                    self.request.sendall(struct.pack('!H',len(response))+response)
                else:
                    self.request.recv(256);self.request.sendall(b'Owned isolated WHOIS fixture; no external registration lookup\r\n')
        for protocol,tool in [('dns','lab_dig'),('whois','lab_whois')]:
            with self.subTest(tool=tool),socketserver.TCPServer(('127.0.0.1',0),Fixture) as server,tempfile.TemporaryDirectory() as folder:
                server.protocol=protocol;threading.Thread(target=server.serve_forever,daemon=True).start()
                try:
                    engine=lab.Registry(Path(folder)/'registry.sqlite',lambda _:None)
                    key=lab.identity({'tenant':'owned-local','runId':tool,'ownerId':1})
                    args={'platform':'LOCAL_LAB','machine':'Owned protocol fixture','targetIp':'127.0.0.1','targetDomain':'','ports':[server.server_address[1]],'startsAt':time.time()-1,'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'operator:owned-loopback-protocol','aiAuthorized':True,'assignmentConfirmed':True,'declaration':'I own this isolated TCP fixture and authorize exactly this protocol check.','providerRulesConfirmed':True,'methods':[tool],'paths':['/'],'maxOperations':1}
                    engine.register(key,args);op=engine.propose(key,{'tool':tool});engine.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
                    result=engine.execute(key,{'operationId':op['id']})
                    self.assertEqual(result['status'],'complete',result);self.assertTrue(lab.complete_evidence(result['result']))
                    import os
                    if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
                        dest=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR']);dest.mkdir(parents=True,exist_ok=True)
                        (dest/(tool+'.json')).write_text(json.dumps({'environment':'isolated-owned-loopback-not-online','operation':result},indent=2)+'\n')
                finally:server.shutdown()
