import json
import os
from pathlib import Path
import tempfile
import time
import unittest
import threading
import http.server
import zap_runner
import lab
from web_engine import Engine

class ZapTests(unittest.TestCase):
    def test_har_omits_bodies_and_credentials(self):
        record={'url':'http://owned.example/','status':200,'responseHeaders':{'content-type':'text/html'},'body':'secret','cookies':['secret'],'requestHeaders':{'Authorization':'secret'}}
        data=json.dumps(zap_runner.har(record))
        self.assertNotIn('secret',data)
        self.assertEqual(zap_runner.har(record)['log']['entries'][0]['response']['content']['text'],'')

    def test_command_requires_isolated_namespace_and_has_no_active_job(self):
        args=zap_runner.command(Path('/tmp/owned'))
        self.assertEqual(args[:4],['/usr/bin/unshare','--user','--map-current-user','--net'])
        self.assertIn('-silent',args)
        self.assertNotIn('-daemon',args)

    @unittest.skipUnless(os.environ.get('HEXB_TEST_ZAP')=='1','explicit real ZAP acceptance')
    def test_real_zap_uses_one_scoped_response_without_target_access(self):
        hits=[]
        class Owned(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path);self.send_response(200);self.send_header('Content-Type','text/html');self.end_headers();self.wfile.write(b'<html>owned fixture only</html>')
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Owned)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with tempfile.TemporaryDirectory()as folder:
                registry=lab.Registry(Path(folder)/'registry.sqlite',lambda _:None)
                key=lab.identity({'tenant':'owned','runId':'zap','ownerId':1})
                url='http://127.0.0.1:'+str(server.server_port)+'/'
                registered=registry.register(key,{'platform':'LOCAL_LAB','targetIp':'127.0.0.1','targetDomain':'','ports':[server.server_port],
                    'expiresAt':time.time()+300,'initialAuthorization':True,'executionMode':'AUTONOMOUS','methods':['lab_zap'],'toolDefaults':{'lab_zap':{}},'paths':['/'],'maxOperations':4,
                    'webConfig':{'url':url,'workflow':'ASSESSMENT','objective':'Inspect my owned fixture','pathPrefixes':['/'],'maxRequests':4,'maxPages':1,'captureScreenshot':False}})
                result=zap_runner.scan(Engine(registry.path,registered['scopeId']))
                self.assertEqual(hits,['/'])
                observation=next(o for o in result['observations']if o['kind']=='zap_passive')
                self.assertTrue(observation['networkIsolated']);self.assertFalse(observation['activeScan'])
                self.assertEqual(len(observation['reportSha256']),64)
                self.assertTrue(observation['version'])
                self.assertTrue(all(f['verificationStatus']=='POTENTIAL'for f in result['findings']))
        finally:server.shutdown();server.server_close()
