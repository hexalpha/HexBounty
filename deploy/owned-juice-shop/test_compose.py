"""Real offline Compose rendering; never pull images or start a container."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

class BundleConfigurationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('docker'),'Docker CLI needed for offline Compose parser')
    def test_rendered_bundle_is_pinned_private_and_storage_isolated(self):
        env={**os.environ,'JUICE_SHOP_DIGEST':'a'*64,'NGINX_DIGEST':'b'*64,'TARGET_BIND_IP':'10.20.30.40'}
        result=subprocess.run(['docker','--context','rootless','compose','-f',str(Path(__file__).with_name('compose.yml')),'config','--format','json'],env=env,capture_output=True,text=True,check=True,timeout=15)
        config=json.loads(result.stdout);app=config['services']['juice-shop'];edge=config['services']['edge']
        self.assertEqual(set(config['services']),{'juice-shop','edge'});self.assertNotIn('ports',app);self.assertTrue(config['networks']['application']['internal'])
        for service in [app,edge]:
            self.assertRegex(service['image'],r'@sha256:[a-f0-9]{64}$');self.assertEqual(service['cap_drop'],['ALL']);self.assertIn('no-new-privileges:true',service['security_opt']);self.assertFalse(service.get('privileged',False));self.assertGreater(int(service['pids_limit']),0)
        self.assertTrue(edge['read_only']);self.assertEqual(edge['user'],'101:101');self.assertEqual({int(p['published']) for p in edge['ports']},{8080,8443});self.assertTrue(all(p['host_ip']=='10.20.30.40' for p in edge['ports']))
        self.assertEqual({v['target'] for v in app['volumes']},{'/juice-shop/data','/juice-shop/logs'});self.assertTrue(all(v['type']=='volume' for v in app['volumes']))
        self.assertTrue(all(v.get('read_only') for v in edge['volumes']));self.assertTrue(config['volumes']['target-tls']['external']);self.assertEqual(config['volumes']['target-tls']['name'],'hexbounty-owned-juice-shop-tls')
        self.assertTrue(all('hexbounty-owned-juice-shop' in v['name'] for v in config['volumes'].values()));self.assertEqual(int(app['mem_limit']),1073741824);self.assertEqual(int(edge['mem_limit']),134217728)
        self.assertIn('node',app['healthcheck']['test']);self.assertEqual(edge['healthcheck']['test'],['CMD','nginx','-t']);self.assertEqual(edge['depends_on']['juice-shop']['condition'],'service_healthy')
        self.assertNotIn('docker.sock',json.dumps(config));self.assertNotIn('network_mode',app)
