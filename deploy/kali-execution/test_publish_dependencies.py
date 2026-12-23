import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('publish_dependencies', Path(__file__).with_name('publish_dependencies.py'))
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.staging = self.root / 'stage'
        self.patch = patch.object(publisher, 'STAGING', self.staging)
        self.patch.start()
        self.binary = self.root / 'binary'
        self.binary.write_bytes(b'reviewed fixture binary')

    def tearDown(self):
        self.patch.stop()
        self.folder.cleanup()

    def stage(self):
        def receipt(name):
            return {'status': 'verified', 'version': publisher.TOOLS[name][0], 'binary': str(self.binary)}
        with patch.object(publisher.dependency_install, 'inventory', side_effect=receipt):
            return publisher.stage()

    def test_staged_files_match_fixed_destinations(self):
        self.stage()
        self.assertEqual(len(publisher.reviewed_files()), 6)

    def test_modified_binary_is_rejected(self):
        self.stage()
        (self.staging / 'gau').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            publisher.reviewed_files()

    def test_redirected_destination_is_rejected(self):
        plan = self.stage()
        plan['files'][0]['target'] = '/etc/sudoers'
        (self.staging / 'plan.json').write_text(json.dumps(plan))
        with self.assertRaises(ValueError):
            publisher.reviewed_files()

    def test_duplicate_file_is_rejected(self):
        plan = self.stage()
        plan['files'][1] = plan['files'][0]
        (self.staging / 'plan.json').write_text(json.dumps(plan))
        with self.assertRaises(ValueError):
            publisher.reviewed_files()

    def test_publication_requires_administrator(self):
        with patch.object(publisher.os, 'geteuid', return_value=1000):
            with self.assertRaises(ValueError):
                publisher.publish()
