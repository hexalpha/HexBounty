import tempfile
from pathlib import Path
import unittest
import test_gate
from preflight import check,environment

class PreflightTests(unittest.TestCase):
    setUp=test_gate.GateTests.setUp
    def test_environment_and_authorization_must_match(self):
        env={'JUICE_SHOP_DIGEST':'a'*64,'NGINX_DIGEST':'b'*64,'TARGET_BIND_IP':'10.20.30.40'}
        self.assertFalse(check(env,self.data,'deployment',self.now)['deploymentPerformed'])
        for key,value in [('TARGET_BIND_IP','0.0.0.0'),('TARGET_BIND_IP','10.20.30.42'),('JUICE_SHOP_DIGEST','latest'),('NGINX_DIGEST','0'*64)]:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):check({**env,key:value},self.data,'deployment',self.now)
    def test_no_unreviewed_shell_or_environment_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'env';p.write_text('JUICE_SHOP_DIGEST='+('a'*64)+'\nNGINX_DIGEST='+('b'*64)+'\nTARGET_BIND_IP=10.20.30.40\n')
            self.assertEqual(environment(p)['TARGET_BIND_IP'],'10.20.30.40')
            p.write_text(p.read_text()+'DOCKER_HOST=unreviewed\n')
            with self.assertRaises(ValueError):environment(p)
    def test_real_example_remains_disabled(self):
        import json
        data=json.loads(Path(__file__).with_name('authorization.example.json').read_text())
        with self.assertRaises(ValueError):check(environment(Path(__file__).with_name('.env.example')),data,'deployment',self.now)
