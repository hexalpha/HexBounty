import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import capabilities
class ReadinessTests(unittest.TestCase):
 def test_readiness_distinguishes_installed_reviewed_tested_and_connected(self):
  def row(name,installed,profiles):return {'name':name,'description':'metadata','installed':installed,'path':'/trusted/'+name if installed else None,'profileIds':profiles,'interfaceTypes':['CLI'],'category':'General Linux utilities','securityClassification':'unclassified executable'}
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp);folder=root/'.config/hexbounty/kali-host-agent/labs';folder.mkdir(parents=True);(folder/'capability-tests.json').write_text(json.dumps({'/trusted/reviewed':{'executionUid':996,'status':'complete','exitCode':0,'validationState':'reviewed_profile_execution_tested'}}))
   with patch('capabilities.snapshot',return_value=[row('reviewed',True,['reviewed-version']),row('unreviewed',True,[]),row('missing',False,[])]),patch('capabilities.Path.home',return_value=root),patch('capabilities.profiles',return_value={'reviewed-version':{'executable':'/trusted/reviewed'}}):result=capabilities.discover()
  records={r['name']:r for r in result['tools']}
  self.assertEqual(records['reviewed']['readinessStates'],['DISCOVERED','INSTALLED','CONFIGURED','EXECUTION_TESTED']);self.assertIn('BLOCKED',records['unreviewed']['readinessStates']);self.assertNotIn('INSTALLED',records['missing']['readinessStates']);self.assertTrue(all(r['connectionState']=='NOT_PROBED'for r in records.values()))

 def test_new_protected_profiles_update_readiness_without_waiting_for_executable_cache(self):
  row={'name':'nuclei','description':'metadata','installed':True,'path':'/usr/bin/nuclei','profileIds':[],'interfaceTypes':['CLI'],'category':'Web security','securityClassification':'known security-tool entry'}
  active={}
  with tempfile.TemporaryDirectory()as tmp,patch('capabilities.snapshot',return_value=[row]),patch('capabilities.Path.home',return_value=Path(tmp)),patch('capabilities.profiles',side_effect=lambda *_:dict(active)):
   before=capabilities.discover();self.assertIn('BLOCKED',before['tools'][0]['readinessStates'])
   active['nuclei-version']={'executable':'/usr/bin/nuclei'}
   after=capabilities.discover();self.assertEqual(after['reviewedProfiles'],['nuclei-version']);self.assertEqual(after['tools'][0]['profileIds'],['nuclei-version']);self.assertIn('CONFIGURED',after['tools'][0]['readinessStates']);self.assertNotIn('BLOCKED',after['tools'][0]['readinessStates'])

class ExecutionOutcomeTests(unittest.TestCase):
 def test_only_successful_worker_receipts_count_as_tested(self):
  from capabilities import successful_execution
  passed={'status':'complete','exitCode':0,'executionUid':996,'validationState':'reviewed_profile_execution_tested'}
  self.assertTrue(successful_execution(passed))
  for changed in [{'status':'failed'},{'exitCode':1},{'exitCode':False},{'executionUid':1000},{'validationState':'inventory_only'}]:
   with self.subTest(changed=changed):
    self.assertFalse(successful_execution({**passed,**changed}))
  for invalid in [None,{},'invalid']:
   self.assertFalse(successful_execution(invalid))

 def test_failed_receipt_is_visible_without_inflating_totals(self):
  row={'name':'sqlmap','description':'metadata','installed':True,'path':'/usr/bin/sqlmap','interfaceTypes':['CLI'],'category':'Web security','securityClassification':'known security-tool entry'}
  receipt={'executionUid':996,'status':'failed','exitCode':1,'validationState':'reviewed_profile_execution_tested'}
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp);folder=root/'.config/hexbounty/kali-host-agent/labs';folder.mkdir(parents=True)
   (folder/'capability-tests.json').write_text(json.dumps({'/usr/bin/sqlmap':receipt}))
   with patch('capabilities.snapshot',return_value=[row]),patch('capabilities.Path.home',return_value=root),patch('capabilities.profiles',return_value={}),patch('capabilities.recon_registry.discover',return_value=[]):
    result=capabilities.discover()
  self.assertEqual(result['actuallyTestedCount'],0)
  self.assertEqual(result['tools'][0]['lastTestResult'],receipt)
  self.assertEqual(result['tools'][0]['validationState'],'execution_failed_or_unverified')
  self.assertNotIn('EXECUTION_TESTED',result['tools'][0]['readinessStates'])

 def test_profiles_outside_path_are_discovered_and_bound_to_exact_binary(self):
  row={'name':'gau','description':'system metadata','installed':True,'path':'/usr/bin/gau','interfaceTypes':['CLI'],'category':'Reconnaissance','securityClassification':'unclassified executable'}
  profiles={'gau-version':{'executable':'/opt/hexbounty-tools/gau-v2.2.4/gau','category':'Reconnaissance'}}
  with tempfile.TemporaryDirectory()as tmp,patch('capabilities.snapshot',return_value=[row]),patch('capabilities.Path.home',return_value=Path(tmp)),patch('capabilities.profiles',return_value=profiles),patch('capabilities.recon_registry.discover',return_value=[]):
   result=capabilities.discover()
  by_path={item['path']:item for item in result['tools']}
  self.assertEqual(by_path['/usr/bin/gau']['profileIds'],[])
  self.assertEqual(by_path['/opt/hexbounty-tools/gau-v2.2.4/gau']['profileIds'],['gau-version'])
  self.assertIn('CONFIGURED',by_path['/opt/hexbounty-tools/gau-v2.2.4/gau']['readinessStates'])
