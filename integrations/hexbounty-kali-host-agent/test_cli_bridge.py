import hashlib,json,os,stat,unittest
from types import SimpleNamespace
from unittest.mock import patch
from cli_bridge import validate_peer,validate_receipt,execute
class PeerTests(unittest.TestCase):
 def peer(self,uid=65534,mapping='1000 1000 1\n',mode=0o660):
  def metadata(p):
   name=str(p)
   return SimpleNamespace(st_mode=(stat.S_IFSOCK|mode)if name.endswith('runner.sock')else(stat.S_IFDIR|0o750),st_uid=65534,st_gid=1000)
  with patch('cli_bridge.Path.lstat',metadata):
   return validate_peer('/run/hexbounty-ai/runner.sock',uid,996,1000,1000,mapping,mapping,65534,65534)
 def test_only_exact_single_identity_overflow_map_is_accepted(self):
  self.assertIn('verified single-identity',self.peer())
  for mapping in ['0 1000 1\n1 100000 65536\n','1000 1000 2\n','0 0 4294967295\n']:
   with self.subTest(mapping=mapping),self.assertRaises(ValueError):self.peer(mapping=mapping)
  with self.assertRaises(ValueError):self.peer(uid=995)
 def test_world_writable_socket_denied(self):
  with self.assertRaises(ValueError):self.peer(mode=0o666)
 def test_receipt_bound_to_request_and_output(self):
  result={'executionUid':996,'dedicatedAccount':True,'profileId':'identity','executionId':'check','stdout':'ok','outputSha256':hashlib.sha256(b'ok').hexdigest()}
  validate_receipt(result,996,'identity','check')
  for key,value in [('executionId','other'),('profileId','kernel'),('stdout','changed'),('executionUid',1000)]:
   with self.subTest(key=key),self.assertRaises(ValueError):validate_receipt({**result,key:value},996,'identity','check')
 def test_readonly_inventory_does_not_hide_completed_execution(self):
  result={'executionUid':996,'dedicatedAccount':True,'profileId':'identity','executionId':'cache-check','stdout':'ok','outputSha256':hashlib.sha256(b'ok').hexdigest()}
  with patch('cli_bridge.socket.socket')as sock,patch('cli_bridge.pwd.getpwnam',return_value=SimpleNamespace(pw_uid=996)),patch('cli_bridge.validate_peer',return_value='test'),patch('cli_bridge.Path.read_text',return_value='65534'),patch('cli_bridge.Path.is_dir',return_value=True),patch('builtins.open',side_effect=OSError('read only')),patch('cli_bridge.http.client.HTTPConnection')as conn:
   import struct
   sock.return_value.getsockopt.return_value=struct.pack('3i',123,996,1000)
   response=conn.return_value.getresponse.return_value;response.status=200;response.read.return_value=json.dumps(result).encode()
   actual=execute('identity','cache-check');self.assertTrue(actual['inventoryCache']['executionUnaffected']);self.assertEqual(actual['executionUid'],996)
if __name__=='__main__':unittest.main()
