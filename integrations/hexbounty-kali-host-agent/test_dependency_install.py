import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dependency_install as dependencies


class DependencyTests(unittest.TestCase):
    def test_unknown_tool_is_rejected(self):
        with self.assertRaises(ValueError):
            dependencies.install('arbitrary-shell')

    def test_root_installation_is_rejected(self):
        with patch.object(dependencies.os, 'geteuid', return_value=0):
            with self.assertRaises(ValueError):
                dependencies.install('gau')

    def test_existing_installation_is_reverified_without_reinstallation(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(dependencies, 'ROOT', Path(folder)):
            root = Path(folder)
            workspace = root / 'existing'
            (workspace / 'bin').mkdir(parents=True)
            binary = workspace / 'bin/gau'
            binary.write_bytes(b'existing binary')
            binary.chmod(0o700)
            destination = root / 'gau-v2.2.4'
            destination.mkdir()
            (destination / 'location.json').write_text(json.dumps({'workspace': str(workspace)}))
            with patch.object(dependencies, 'run') as run, patch.object(dependencies.subprocess, 'run') as metadata:
                metadata.return_value.stdout = '\tmod\tgithub.com/lc/gau/v2\tv2.2.4\th1:example\n'
                receipt = dependencies.install('gau')
            self.assertEqual(receipt['status'], 'verified')
            self.assertEqual(run.call_count, 1)
            self.assertEqual(binary.read_bytes(), b'existing binary')
            self.assertEqual(dependencies.inventory('gau')['status'], 'verified')
            binary.write_bytes(b'changed')
            self.assertEqual(dependencies.inventory('gau')['status'], 'verification_failed')

    def test_install_failure_is_recorded_and_can_be_retried(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(dependencies, 'ROOT', Path(folder)):
            with patch.object(dependencies, 'run', side_effect=ValueError('failure')):
                self.assertEqual(dependencies.install('gau')['status'], 'failed')
                self.assertEqual(dependencies.install('gau')['status'], 'failed')
            self.assertEqual(dependencies.inventory('gau')['status'], 'failed')
            self.assertFalse((Path(folder) / 'gau-v2.2.4').exists())

    def test_external_receipt_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(dependencies, 'ROOT', Path(folder)):
            receipt = {'name': 'gau', 'status': 'verified', 'binary': '/usr/bin/python3'}
            dependencies.save(Path(folder) / 'gau.json', receipt)
            self.assertEqual(dependencies.inventory('gau')['status'], 'verification_failed')
