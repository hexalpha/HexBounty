"""Own-process signal tests only; never stop the deployed candidate."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from harness_runner import supervise

class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.record=Path(self.tmp.name)/'receipt.json'
    def run_child(self,script,**kw):return supervise(['/usr/bin/python3','-c',script],self.record,timeout=kw.pop('timeout',3),grace=.15,**kw)
    def test_success_and_failure_are_recorded_without_retry(self):
        for code in [0,7]:
            r=self.run_child('raise SystemExit('+str(code)+')');self.assertEqual(r['returnCode'],code);self.assertFalse(r['automaticRetry']);self.assertTrue(r['groupCleanupComplete']);self.assertEqual(json.loads(self.record.read_text())['returnCode'],code)
    def test_deadline_records_term_and_escalates_ignoring_child(self):
        r=self.run_child('import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(5)',timeout=.15)
        self.assertEqual(r['reason'],'supervisor_timeout');self.assertEqual(r['returnCode'],-signal.SIGKILL);self.assertLess(r['durationSeconds'],1)
        self.assertTrue(any(e['event']=='forwarded_sigterm' for e in r['events']))
    def test_cancel_has_distinct_reason(self):
        stop=threading.Event();threading.Timer(.15,stop.set).start();r=self.run_child('import time;time.sleep(5)',cancel=stop)
        self.assertEqual(r['reason'],'operator_cancel');self.assertEqual(r['exitSignal'],signal.SIGTERM)
    def test_external_signal_records_sender_and_child_cleanup(self):
        runner=Path(__file__).with_name('harness_runner.py')
        code="import sys;sys.path.insert(0,sys.argv[1]);from harness_runner import supervise;supervise(['/usr/bin/python3','-c','import time;time.sleep(5)'],sys.argv[2],timeout=5,grace=.1)"
        with subprocess.Popen(['/usr/bin/python3','-c',code,str(runner.parent),str(self.record)]) as proc:
            deadline=time.monotonic()+3
            while not self.record.exists():
                self.assertLess(time.monotonic(),deadline);time.sleep(.01)
            os.kill(proc.pid,signal.SIGTERM);proc.wait(timeout=2)
        r=json.loads(self.record.read_text());event=next(e for e in r['events'] if e['event']=='received_signal')
        self.assertEqual(event['senderPid'],os.getpid());self.assertEqual(event['senderUid'],os.getuid());self.assertEqual(r['reason'],'external_signal');self.assertFalse(r['automaticRetry'])
        if os.environ.get('HEXB_HARNESS_TEST_EVIDENCE_DIR'):
            dest=Path(os.environ['HEXB_HARNESS_TEST_EVIDENCE_DIR']);dest.mkdir(parents=True,exist_ok=True);(dest/'controlled-signal.json').write_text(json.dumps(r,indent=2)+'\n')
    def test_cancel_cleans_grandchild_even_after_leader_exits(self):
        child_pid=Path(self.tmp.name)/'child.pid'
        child="import os,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);open("+repr(str(child_pid))+",'w').write(str(os.getpid()));time.sleep(10)"
        script="import subprocess,time;subprocess.Popen(['/usr/bin/python3','-c',"+repr(child)+"]);time.sleep(10)"
        stop=threading.Event()
        def cancel_ready():
            deadline=time.monotonic()+3
            while time.monotonic()<deadline and not (child_pid.exists() and child_pid.stat().st_size):time.sleep(.01)
            stop.set()
        watcher=threading.Thread(target=cancel_ready);watcher.start()
        try:r=self.run_child(script,timeout=5,cancel=stop)
        finally:stop.set();watcher.join(4)
        self.assertEqual(r['reason'],'operator_cancel')
        pid=int(child_pid.read_text());stat=Path('/proc')/str(pid)/'stat'
        self.assertTrue(not stat.exists() or stat.read_text().rsplit(')',1)[1].split()[0]=='Z','owned grandchild must no longer execute')

    def test_normal_leader_exit_cannot_leave_background_child(self):
        r=self.run_child("import subprocess;subprocess.Popen(['/usr/bin/python3','-c','import time;time.sleep(10)'])")
        self.assertEqual(r['reason'],'orphaned_descendants');self.assertTrue(r['groupCleanupComplete'])

    def test_direct_child_signal_is_not_misattributed_to_sender(self):
        r=self.run_child('import os,signal;os.kill(os.getpid(),signal.SIGTERM)')
        self.assertEqual(r['exitSignal'],signal.SIGTERM);self.assertFalse(r['signalSenderObserved']);self.assertEqual(r['reason'],'child_failure')

    def test_cli_record_location_survives_isolated_job_directory_change(self):
        from unittest.mock import patch
        import harness_runner
        original=Path.cwd()
        expected=original/'receipts'/'owned.json'
        seen=[]
        def observe(command,record,**limits):
            seen.append(record)
            return {'returnCode':0,'groupCleanupComplete':True,'reason':'completed'}
        try:
            with patch.object(sys,'argv',['harness_runner.py','isolated-pipeline','--record','receipts/owned.json']),patch.dict(os.environ,{},clear=False),patch.object(harness_runner,'supervise',side_effect=observe):
                self.assertEqual(harness_runner.main(),0)
            self.assertEqual(seen,[expected])
        finally:os.chdir(original)

    def test_timeout_is_not_success_when_child_cleans_up_with_zero(self):
        from harness_runner import exit_status
        r=self.run_child('import signal,time;signal.signal(signal.SIGTERM,lambda *_:exit(0));time.sleep(10)',timeout=.2)
        self.assertEqual(r['returnCode'],0);self.assertEqual(exit_status(r),124)
        if os.environ.get('HEXB_HARNESS_TEST_EVIDENCE_DIR'):
            dest=Path(os.environ['HEXB_HARNESS_TEST_EVIDENCE_DIR']);dest.mkdir(parents=True,exist_ok=True);(dest/'controlled-timeout.json').write_text(json.dumps({'receipt':r,'cliExitCode':exit_status(r)},indent=2)+'\n')
    def test_correlation_and_ancestry_omit_arguments_and_environment(self):
        marker=Path(self.tmp.name)/'correlation'
        script='import os;open('+repr(str(marker))+',"w").write(os.environ["HEXB_HARNESS_EXECUTION_ID"])'
        r=self.run_child(script);self.assertEqual(marker.read_text(),r['executionId']);self.assertEqual(len(r['executionId']),32)
        self.assertTrue(r['ancestryAtStart']);self.assertEqual(r['childAtStart']['processGroup'],r['childPid'])
        self.assertNotIn('argv',json.dumps(r));self.assertNotIn('environment',json.dumps(r))
    def test_parent_exit_fails_closed_and_cleans_owned_child(self):
        runner=Path(__file__).with_name('harness_runner.py')
        inner="import sys;sys.path.insert(0,sys.argv[1]);from harness_runner import supervise;supervise(['/usr/bin/python3','-c','import time;time.sleep(10)'],sys.argv[2],timeout=5,grace=.1)"
        launcher="import subprocess,sys,time,os;from pathlib import Path;p=subprocess.Popen(['/usr/bin/python3','-c',sys.argv[1],sys.argv[2],sys.argv[3]],start_new_session=True);end=time.monotonic()+3\nwhile not Path(sys.argv[3]).exists() and time.monotonic()<end:time.sleep(.01)\n"
        subprocess.run(['/usr/bin/python3','-c',launcher,inner,str(runner.parent),str(self.record)],check=True,timeout=4)
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if self.record.exists() and 'finishedAt' in json.loads(self.record.read_text()):break
            time.sleep(.02)
        r=json.loads(self.record.read_text());self.assertEqual(r['reason'],'parent_lost');self.assertTrue(r['groupCleanupComplete']);self.assertFalse(r['automaticRetry'])
        if os.environ.get('HEXB_HARNESS_TEST_EVIDENCE_DIR'):
            dest=Path(os.environ['HEXB_HARNESS_TEST_EVIDENCE_DIR']);dest.mkdir(parents=True,exist_ok=True);(dest/'controlled-parent-loss.json').write_text(json.dumps(r,indent=2)+'\n')

    def test_invalid_siginfo_cannot_terminate_or_attribute_a_sender(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        original=signal.sigtimedwait;calls=[0]
        def observed(signals,timeout):
            calls[0]+=1
            if calls[0]==1:return SimpleNamespace(si_signo=-1217267544,si_pid=47672129,si_uid=0,si_code=4)
            return original(signals,timeout)
        with patch('harness_runner.signal.sigtimedwait',side_effect=observed):r=self.run_child('import time;time.sleep(.1)')
        self.assertEqual(r['reason'],'completed');self.assertEqual(r['returnCode'],0);self.assertFalse(r['signalSenderObserved']);self.assertFalse(any(e['event']=='forwarded_sigterm'for e in r['events']));self.assertTrue(any(e['event']=='invalid_signal_metadata'for e in r['events']))
