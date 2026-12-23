"""Read-only launcher selection regression tests; never calls Docker."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

LAUNCHER = Path(__file__).with_name('hexbounty.sh').resolve()


class TerminalPolicyLauncherTests(unittest.TestCase):
    def test_env_overlay_selection_after_fresh_launcher_processes(self):
        for backend in ('host-ssh', 'docker', ''):
            with self.subTest(backend=backend), tempfile.TemporaryDirectory() as root:
                environment = Path(root) / '.env'
                environment.write_text('HEXB_TERMINAL_BACKEND=' + backend + '\nHEXB_HOST_TERMINAL_COMMAND_POLICY=unrestricted\n')
                for _ in range(2):
                    result = subprocess.run(
                        ['bash', '-c', 'source "$1"; DEPLOY_DIR="$2"; ENV_FILE="$2/.env"; COMPOSE_FILE="$2/compose.yml"; configure_compose_files; printf "%s\\n" "${COMPOSE_FILES[@]}"; read_env_value HEXB_HOST_TERMINAL_COMMAND_POLICY',
                         'test', str(LAUNCHER), root], capture_output=True, text=True,
                        env={**os.environ, 'HEXB_TERMINAL_BACKEND': 'docker'}, check=True,
                    )
                    lines = result.stdout.splitlines()
                    self.assertEqual(lines[-1], 'unrestricted')
                    self.assertEqual(any(line.endswith('compose.host-ssh.yml') for line in lines), backend == 'host-ssh')

    def test_overlay_defaults_to_exact_and_retains_readonly_keys(self):
        overlay = LAUNCHER.parent.parent / 'compose.host-ssh.yml'
        text = overlay.read_text()
        self.assertIn('HEXB_HOST_TERMINAL_COMMAND_POLICY:-exact', text)
        self.assertEqual(text.count('read_only: true'), 2)
        self.assertNotIn('--privileged', text)

    def test_docker_rollback_can_preserve_the_explicit_context_budget(self):
        base = (LAUNCHER.parent.parent / 'compose.yml').read_text()
        self.assertIn('HEXB_LLM_CONTEXT_WINDOW: ${HEXB_LLM_CONTEXT_WINDOW:-}', base)


if __name__ == '__main__':
    unittest.main()
