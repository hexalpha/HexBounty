"""Run with python3 -m unittest discover -s deploy/hexbounty/scripts -p test_browser.py."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import MagicMock, patch

SOURCE = Path(__file__).with_name('hexbounty.sh')
CODE = SOURCE.read_text().split('desktop_open() {', 1)[1].split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
URL = 'https://127.0.0.1:8543/login'


class BrowserTests(unittest.TestCase):
    def launch(self, available, choice='', executable='', browser='', uid=1000, rc=0):
        process = MagicMock()
        process.wait.return_value = rc
        output = io.StringIO()
        with patch.dict(os.environ, {'DISPLAY': ':0', 'USER': 'desktop', 'BROWSER': browser}, clear=True), \
             patch('os.geteuid', return_value=uid), \
             patch('sys.argv', ['browser', URL, choice, executable]), \
             patch('shutil.which', side_effect=lambda name: '/usr/bin/' + name if name in available else None), \
             patch('tempfile.mkstemp', side_effect=lambda **kw: (os.open(os.devnull, os.O_WRONLY), '/private/test.log')), \
             patch('subprocess.Popen', return_value=process) as spawn, \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            try:
                exec(compile(CODE, str(SOURCE), 'exec'), {})
            except SystemExit as exc:
                self.assertEqual(exc.code, 0)
        return spawn, output.getvalue()

    def test_browser_environment_priority_and_detached_stdio(self):
        spawn, _ = self.launch({'firefox', 'xdg-open'}, browser='firefox')
        self.assertEqual(spawn.call_args.args[0], ['/usr/bin/firefox', URL])
        self.assertTrue(spawn.call_args.kwargs['start_new_session'])
        self.assertEqual(spawn.call_args.kwargs['stdin'], subprocess.DEVNULL)

    def test_default_uses_xdg_before_chrome(self):
        spawn, _ = self.launch({'xdg-open', 'google-chrome'})
        self.assertEqual(spawn.call_args.args[0][0], '/usr/bin/xdg-open')

    def test_gio_open(self):
        spawn, _ = self.launch({'gio', 'firefox'})
        self.assertEqual(spawn.call_args.args[0], ['/usr/bin/gio', 'open', URL])

    def test_explicit_firefox_overrides_environment(self):
        spawn, _ = self.launch({'firefox', 'xdg-open'}, choice='firefox', browser='xdg-open')
        self.assertEqual(spawn.call_args.args[0], ['/usr/bin/firefox', URL])

    def test_root_never_spawns(self):
        spawn, output = self.launch({'xdg-open'}, uid=0)
        spawn.assert_not_called()
        self.assertIn('refusing root', output)

    def test_failure_reports_exit_and_url(self):
        _, output = self.launch({'firefox'}, choice='firefox', rc=9)
        self.assertIn('exited 9', output)
        self.assertIn(URL, output)

    def test_no_browser_never_calls_python(self):
        result = subprocess.run(['bash', '-c', 'source "$1"; parse_args --no-browser; python3() { exit 77; }; desktop_open "$LOGIN_URL"', 'test', str(SOURCE)], capture_output=True)
        self.assertEqual(result.returncode, 0)

    def test_browser_path_validation(self):
        for arguments, success in [(['--browser-path', '/bin/true'], True), (['--browser-path', '/missing/browser'], False), (['--browser-path', 'relative'], False), (['--browser'], False)]:
            result = subprocess.run(['bash', str(SOURCE), '--help', *arguments], capture_output=True)
            self.assertEqual(result.returncode == 0, success)


if __name__ == '__main__':
    unittest.main()
