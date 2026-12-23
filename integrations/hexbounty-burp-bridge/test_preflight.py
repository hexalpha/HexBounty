import sys,tempfile,unittest
from pathlib import Path
from preflight import running_burp_pids
class ProcessDetectionTests(unittest.TestCase):
 def test_runtime_identity_detects_path_lookup_java_without_trusting_argv0(self):
  java=Path('/usr/lib/jvm/java-21-openjdk-amd64/bin/java')
  with tempfile.TemporaryDirectory()as tmp:
   root=Path(tmp)
   for pid,argv0,runtime in [('10','java',java),('11',str(java),java),('12','/fake/java',Path(sys.executable))]:
    node=root/pid;node.mkdir();(node/'exe').symlink_to(runtime);(node/'cmdline').write_bytes(b'\0'.join([argv0.encode(),b'-jar',b'/usr/share/burpsuite/burpsuite.jar']))
   self.assertEqual(running_burp_pids(root),[10,11])
