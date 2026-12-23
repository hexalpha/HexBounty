import http.server
import tempfile
import threading
import time
from pathlib import Path
import unittest
from unittest.mock import Mock,patch
import accept_phase58
from accept_phase62 import cleanup_fixture

class CleanupTests(unittest.TestCase):
    def test_failed_revocation_is_persisted_and_fixture_always_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            for result in [(503,'',b''),TimeoutError('fixture timeout')]:
                fixture=Mock()
                with patch('accept_phase62.request',side_effect=result if isinstance(result,Exception) else None,return_value=result) as request:
                    receipt=cleanup_fixture(object(),'/runs/owned/lab','scope-owned',fixture,folder)
                self.assertFalse(receipt['scopeRevocationAcknowledged']);self.assertTrue(receipt['fixtureClosed']);fixture.close.assert_called_once();self.assertEqual(request.call_args.kwargs['timeout'],3);self.assertTrue((Path(folder)/'cleanup.json').exists())
    def test_fixture_failure_is_not_reported_as_clean_success(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture=Mock();fixture.close.side_effect=OSError('fixture')
            r=cleanup_fixture(None,None,None,fixture,folder)
            self.assertTrue(r['scopeRevocationAcknowledged']);self.assertFalse(r['fixtureClosed']);self.assertEqual(r['fixtureErrorType'],'OSError')
    def test_real_local_request_timeout_is_bounded(self):
        class Slow(http.server.BaseHTTPRequestHandler):
            def do_GET(self):time.sleep(.3)
            def log_message(self,*_):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Slow);threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            with patch('accept_phase58.BASE','http://127.0.0.1:'+str(server.server_port)):
                started=time.monotonic()
                with self.assertRaises((TimeoutError,OSError)):accept_phase58.request(accept_phase58.session(),'/owned',timeout=.05)
                self.assertLess(time.monotonic()-started,.25)
        finally:server.shutdown();server.server_close()
