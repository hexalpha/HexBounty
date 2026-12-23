import tempfile
import time
from pathlib import Path
import unittest
from unittest.mock import patch

import lab
import scope


class ResolutionTests(unittest.TestCase):
    def test_multiple_addresses_select_one_permitted_ipv4_and_preserve_snapshot(self):
        addresses=['1.1.1.1','8.8.8.8','2606:4700:4700::1111']
        with patch('scope.resolved_addresses',return_value=addresses):
            resolved=scope.resolve_target('Owned.Example','PRIVATE_ASSESSMENT',['1.1.1.0/24'])
            self.assertEqual(resolved['targetIp'],'8.8.8.8')
            self.assertEqual(resolved['dnsAddresses'],addresses)
            scope.pinned('owned.example','8.8.8.8',dns_addresses=addresses)
            with self.assertRaises(ValueError):scope.pinned('owned.example','8.8.8.8')
        with patch('scope.resolved_addresses',return_value=['9.9.9.9']):
            with self.assertRaisesRegex(ValueError,'binding changed'):
                scope.pinned('owned.example','8.8.8.8',dns_addresses=addresses)

    def test_invalid_names_and_excluded_addresses_fail_closed(self):
        with patch('scope.resolved_addresses',return_value=['1.1.1.1']):
            with self.assertRaises(ValueError):scope.resolve_target('https://outside.example','PRIVATE_ASSESSMENT',[])
            with self.assertRaises(ValueError):scope.resolve_target('owned.example','PRIVATE_ASSESSMENT',['1.1.1.1'])
            with self.assertRaises(ValueError):scope.resolve_target('owned.example','UNKNOWN',[])

    def test_local_named_fixture_keeps_exclusions_and_rebinding_checks(self):
        args={'platform':'LOCAL_LAB','targetIp':'127.0.0.1','targetDomain':'localhost.localdomain',
              'ports':[8080],'expiresAt':time.time()+300,'startsAt':time.time()-1,'vpnInterface':'lo',
              'declaration':'I own this isolated loopback fixture and authorize these checks.',
              'providerRulesConfirmed':True,'methods':['lab_web'],'paths':['/'],'maxOperations':2,
              'dnsAddresses':['127.0.0.1','::1'],'excludedAssets':[]}
        with patch('scope.resolved_addresses',return_value=['127.0.0.1','::1']):
            self.assertEqual(scope.validate(args),'127.0.0.1')
            with self.assertRaisesRegex(ValueError,'excluded'):
                scope.validate({**args,'excludedAssets':['127.0.0.0/8']})
        with patch('scope.resolved_addresses',return_value=['127.0.0.2','::1']):
            with self.assertRaisesRegex(ValueError,'binding changed'):scope.validate(args)

    def test_resolution_rpc_does_not_create_assessment_authority(self):
        with tempfile.TemporaryDirectory()as folder:
            registry=lab.Registry(Path(folder)/'ledger.sqlite',lambda _:None)
            identity={'tenant':'owned','runId':'resolution','ownerId':1}
            with patch('scope.resolved_addresses',return_value=['1.1.1.1']):
                result=registry.call('lab_resolve',{'identity':identity,'domain':'owned.example','platform':'PRIVATE_ASSESSMENT','excludedAssets':[]})
            self.assertEqual(result['targetIp'],'1.1.1.1')
            with registry.db()as db:
                self.assertEqual(db.execute('SELECT count(*) FROM scopes').fetchone()[0],0)
                self.assertEqual(db.execute('SELECT count(*) FROM operations').fetchone()[0],0)
