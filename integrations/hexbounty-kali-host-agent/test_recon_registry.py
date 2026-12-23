import unittest
import subprocess
from unittest.mock import patch

import recon_registry


class ReconRegistryTests(unittest.TestCase):
    def tearDown(self):
        recon_registry._discover.cache_clear()
        recon_registry._package_catalog.cache_clear()

    def test_only_reviewed_adapters_can_be_available_for_execution(self):
        with patch.object(recon_registry, "_protected_executable", return_value=True), \
             patch.object(recon_registry, "_package_version", return_value="1.2.3"), \
             patch.object(recon_registry.adapters, "available", side_effect=lambda name: name in {"lab_httpx", "lab_nmap"}):
            rows = recon_registry._discover(271828)

        by_id = {row["toolId"]: row for row in rows if row["toolId"]}
        self.assertEqual(by_id["lab_httpx"]["availability"], "available")
        self.assertIn("fixed single-url", by_id["lab_httpx"]["executionConfiguration"].lower())
        self.assertEqual(by_id["lab_nmap"]["executionState"], "reviewed_adapter")
        self.assertEqual(by_id["lab_subfinder"]["availability"], "unavailable")
        inventory_only = [row for row in rows if row["toolId"] is None]
        self.assertGreaterEqual(len(inventory_only), 7)
        self.assertTrue(all(row["availability"] == "installed_inventory_only" for row in inventory_only))
        self.assertTrue(all(row["outputParser"] is None for row in inventory_only))
        self.assertTrue(all(row["targetExpansion"] == "disabled" for row in inventory_only))

    def test_all_requested_tools_have_inventory_records(self):
        with patch.object(recon_registry, "_protected_executable", return_value=False), \
             patch.object(recon_registry.artifacts, "content", side_effect=ValueError("missing")):
            rows = recon_registry._discover(17)
        self.assertEqual(len(rows), 22)
        self.assertTrue(all(row["verificationStatus"] == "missing_or_untrusted" for row in rows))
        self.assertTrue(all(row["working"] is None for row in rows if row["toolId"] is None))

    def test_callers_cannot_mutate_cached_inventory(self):
        with patch.object(recon_registry, "_protected_executable", return_value=False), \
             patch.object(recon_registry.artifacts, "content", side_effect=ValueError("missing")):
            rows = recon_registry.discover()
            rows[0]["permissions"].append("unauthorized mutation")
            rows[0]["installed"] = True
            fresh = recon_registry.discover()
        self.assertFalse(fresh[0]["installed"])
        self.assertNotIn("unauthorized mutation", fresh[0]["permissions"])

    def test_local_installation_receipts_do_not_enable_execution(self):
        receipt = {'status': 'verified', 'version': 'v2.2.4', 'executionState': 'inventory_only'}
        with patch.object(recon_registry, '_protected_executable', return_value=False), \
             patch.object(recon_registry.artifacts, 'content', side_effect=ValueError('missing')), \
             patch.object(recon_registry.dependency_install, 'inventory', side_effect=lambda name: receipt if name == 'gau' else None):
            rows = recon_registry.discover()
        gau = next(row for row in rows if row['name'] == 'gau')
        self.assertEqual(gau['localInstallation'], receipt)
        self.assertFalse(gau['installed'])
        self.assertEqual(gau['availability'], 'unavailable')
        self.assertIsNone(gau['toolId'])

    def test_package_versions_are_batched_and_handle_multiarch_owners(self):
        recon_registry._package_catalog.cache_clear()
        owners = subprocess.CompletedProcess([], 1, stdout=b'nmap: /usr/lib/nmap/nmap\nnaabu:amd64: /usr/bin/naabu\n')
        versions = subprocess.CompletedProcess([], 0, stdout=b'nmap\t7.99\nnaabu:amd64\t2.7\n')
        with patch.object(recon_registry, '_protected_executable', return_value=True), \
             patch.object(recon_registry.subprocess, 'run', side_effect=[owners,versions]) as runner:
            result=recon_registry._package_catalog(1)
            self.assertEqual(result['/usr/lib/nmap/nmap'],'7.99')
            self.assertEqual(result['/usr/bin/naabu'],'2.7')
            self.assertEqual(runner.call_count,2)
            self.assertEqual(recon_registry._package_catalog(1),result)
            self.assertEqual(runner.call_count,2)

    def test_missing_executable_is_not_reported_as_available(self):
        with patch.object(recon_registry, "_protected_executable", return_value=False), \
             patch.object(recon_registry.artifacts, "content", side_effect=ValueError("missing artifact")), \
             patch.object(recon_registry, "_package_version") as package_version:
            rows = recon_registry._discover(314159)
        self.assertTrue(all(not row["installed"] for row in rows))
        self.assertTrue(all(row["version"] is None for row in rows))
        package_version.assert_not_called()


if __name__ == "__main__":
    unittest.main()
