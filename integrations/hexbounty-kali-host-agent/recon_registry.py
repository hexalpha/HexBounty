"""Readiness metadata for reviewed reconnaissance adapters and inventory-only candidates.

This registry never turns an installed binary into an executable MCP capability.
Only entries with a reviewed adapter may be proposed by the assessment engine.
"""

from __future__ import annotations

import os
import copy
import functools
from pathlib import Path
import stat
import subprocess
import time

import adapters
import artifacts
import dependency_install


_DEFINITIONS = (
    {
        "toolId": "lab_zap", "name": "OWASP ZAP", "binary": "/usr/bin/zaproxy",
        "description": "Offline passive analysis of sanitized headers from one approved response.",
        "categories": ["vulnerability-assessment"], "targetTypes": ["approved HTTP or HTTPS origin/path"],
        "permissions": ["operator authorization"], "timeoutSeconds": 70,
        "executionConfiguration": "Isolated user/network namespace; no active scan, spider, body export or credentials.",
        "outputParser": "zap-passive-v1", "scopeRequirements": ["web configuration and bounded GET request"],
        "errorClassification": ["runtime unavailable", "timeout", "report invalid"],
        "evidenceHandling": "sanitized passive indicators, source HTTP evidence and report digest",
    },
    {
        "toolId": "lab_feroxbuster", "name": "feroxbuster", "binary": "/usr/bin/feroxbuster",
        "description": "Bounded GET enumeration of explicitly approved paths.",
        "categories": ["content-discovery"], "targetTypes": ["exact IPv4, HTTP port and paths"],
        "permissions": ["operator authorization"], "timeoutSeconds": 25,
        "executionConfiguration": "One thread and scan; one request/second; sealed path input; no recursion, redirects, extraction or wildcard calibration.",
        "outputParser": "feroxbuster-jsonl-v1", "scopeRequirements": ["root and requested paths explicitly approved"],
        "errorClassification": ["timeout", "input integrity failure", "scope rejected"],
        "evidenceHandling": "bounded JSONL path observations and evidence checksum",
    },
    {
        "toolId": "lab_ffuf", "name": "ffuf", "binary": "/usr/bin/ffuf",
        "description": "GET metadata for one to eight explicitly approved paths.",
        "categories": ["content-discovery"], "targetTypes": ["exact IPv4, port and paths"],
        "permissions": ["operator authorization"], "timeoutSeconds": 25,
        "executionConfiguration": "One worker; one request/second; GET; sealed scoped wordlist; no recursion, redirects or response bodies.",
        "outputParser": "ffuf-jsonl-v1", "scopeRequirements": ["approved HTTP port and exact paths"],
        "errorClassification": ["timeout", "input integrity failure", "scope rejected"],
        "evidenceHandling": "bounded JSONL path observations and evidence checksum",
    },
    {
        "toolId": "lab_naabu", "name": "naabu", "binary": "/usr/bin/naabu",
        "description": "Unprivileged TCP connect discovery on explicitly approved ports.",
        "categories": ["port-discovery"], "targetTypes": ["exact authorized IPv4 and ports"],
        "permissions": ["operator authorization"], "timeoutSeconds": 25,
        "executionConfiguration": "Connect scan; one worker; two probes per second; one pass; no host discovery.",
        "outputParser": "naabu-jsonl-v1", "scopeRequirements": ["exact IPv4", "one to eight approved ports"],
        "errorClassification": ["timeout", "scope rejected", "invalid JSONL"],
        "evidenceHandling": "bounded redacted JSONL, informational services and evidence checksum",
    },
    {
        "toolId": "lab_whatweb", "name": "whatweb", "binary": "/usr/bin/whatweb",
        "description": "Single approved HTTP root request with HTTPServer fingerprinting.",
        "categories": ["http-enumeration"], "targetTypes": ["exact authorized IPv4 and port"],
        "permissions": ["operator authorization"], "timeoutSeconds": 25,
        "executionConfiguration": "Aggression 1; HTTPServer plugin only; one thread; no redirects or cookies; 256 MiB address-space and 10 CPU-second limits.",
        "outputParser": "whatweb-json-v1", "scopeRequirements": ["exact pinned IPv4", "approved root path and port"],
        "errorClassification": ["timeout", "invalid JSON", "scope rejected", "resource limit"],
        "evidenceHandling": "redacted bounded JSON, informational observation and per-operation SHA-256",
    },
    {
        "toolId": "lab_subfinder",
        "name": "Subfinder",
        "binary": "/usr/bin/subfinder",
        "description": "Passive subdomain candidates through the approved local source mediator.",
        "categories": ["passive-reconnaissance", "subdomain-discovery"],
        "targetTypes": ["explicit DNS domain"],
        "permissions": ["operator authorization", "passive-source permission", "mediator permission"],
        "timeoutSeconds": 25,
        "executionConfiguration": "Fixed argv; crt.sh source only; local mediated proxy; one request rate; bounded result count and run time.",
        "outputParser": "subfinder-jsonl-v1",
        "scopeRequirements": ["exact operator-approved root domain", "candidate remains untested until scope checked"],
        "errorClassification": ["mediator unavailable", "provider unavailable", "invalid JSONL", "timeout", "network policy denied"],
        "evidenceHandling": "redacted raw stdout/stderr, normalized passive candidates, per-operation SHA-256",
    },
    {
        "toolId": "lab_httpx",
        "name": "ProjectDiscovery httpx",
        "binary": adapters.DESCRIPTORS["lab_httpx"]["path"],
        "description": "Single-host, single-approved-port HTTP metadata probe with bounded response data.",
        "categories": ["http-discovery", "service-enumeration"],
        "targetTypes": ["exact authorized IPv4 and port"],
        "permissions": ["operator authorization"],
        "timeoutSeconds": 8,
        "executionConfiguration": "Fixed single-URL JSON probe; one thread; one request per second; no redirects; bounded response sizes.",
        "outputParser": "projectdiscovery-httpx-jsonl-v1",
        "scopeRequirements": ["exact pinned IPv4", "approved port", "root path explicitly approved"],
        "errorClassification": ["binary mismatch", "timeout", "connection failure", "invalid JSONL", "scope rejected"],
        "evidenceHandling": "redacted bounded JSONL, normalized response metadata, per-operation SHA-256",
    },
    {
        "toolId": "lab_nmap",
        "name": "Nmap",
        "binary": "/usr/lib/nmap/nmap",
        "description": "Unprivileged connect scan and minimal service metadata on explicitly approved ports.",
        "categories": ["service-enumeration", "port-discovery"],
        "targetTypes": ["exact authorized IPv4 and ports"],
        "permissions": ["operator authorization"],
        "timeoutSeconds": 25,
        "executionConfiguration": "Unprivileged TCP connect; service version intensity 0; max rate 2; fixed host timeout; XML to stdout.",
        "outputParser": "nmap-xml-v1",
        "scopeRequirements": ["one exact pinned IPv4", "one to eight approved TCP ports", "no scripts or UDP"],
        "errorClassification": ["scope rejected", "timeout", "invalid XML", "connection failure", "nonzero exit"],
        "evidenceHandling": "bounded XML stdout, normalized in-scope services, per-operation SHA-256",
    },
)

# These binaries may be reported as installed, but are not registered execution
# adapters. A reviewed profile and independent scope controls are required first.
_INVENTORY_ONLY = (
    ("assetfinder", "/usr/bin/assetfinder", "Passive asset discovery", "passive-reconnaissance"),
    ("gau", "/usr/bin/gau", "Historical URL discovery", "passive-reconnaissance"),
    ("nuclei", "/usr/bin/nuclei", "Template vulnerability assessment", "vulnerability-assessment"),
    ("testssl.sh", "/usr/bin/testssl", "TLS configuration assessment", "vulnerability-assessment"),
    ("gitleaks", "/usr/bin/gitleaks", "Repository secret detection", "source-analysis"),
    ("trivy", "/usr/bin/trivy", "Component vulnerability analysis", "source-analysis"),
    ("checkov", "/usr/bin/checkov", "Infrastructure configuration analysis", "source-analysis"),
    ("semgrep", "/usr/bin/semgrep", "Static source analysis", "source-analysis"),
    ("sqlmap", "/usr/bin/sqlmap", "Controlled SQL injection validation", "controlled-validation"),
    ("Burp Suite Community", "/usr/bin/burpsuite", "Interactive web application assessment", "vulnerability-assessment"),
    ("amass", "/usr/bin/amass", "Passive asset discovery", "passive-reconnaissance"),
    ("katana", "/usr/bin/katana", "Web crawling", "http-enumeration"),
    ("arjun", "/usr/bin/arjun", "Parameter discovery", "parameter-enumeration"),
    ("waybackurls", "/usr/bin/waybackurls", "Historical URL discovery", "passive-reconnaissance"),
)


def _protected_executable(path: str) -> bool:
    try:
        resolved = Path(path).resolve(strict=True)
        metadata = resolved.stat()
        usr = Path("/usr").stat()
        return (
            stat.S_ISREG(metadata.st_mode)
            and metadata.st_mode & 0o111
            and os.access(resolved, os.X_OK)
            and metadata.st_uid == usr.st_uid
            and metadata.st_uid != os.geteuid()
            and not metadata.st_mode & 0o022
            and not os.access(resolved, os.W_OK)
        )
    except OSError:
        return False


@functools.lru_cache(maxsize=2)
def _package_catalog(bucket):
    if not _protected_executable('/usr/bin/dpkg-query'):
        return {}
    paths = {str(Path(row['binary']).resolve()) for row in _DEFINITIONS}
    paths.update(str(Path(row[1]).resolve()) for row in _INVENTORY_ONLY)
    try:
        owners = subprocess.run(['/usr/bin/dpkg-query', '-S', '--', *sorted(paths)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=False,
            env={'PATH':'/usr/bin:/bin', 'LANG':'C'})
        packages = {}
        import re
        for line in owners.stdout.decode(errors='replace').splitlines():
            if ': ' not in line:continue
            package, path = line.rsplit(': ', 1)
            if path in paths and re.fullmatch(r'[a-z0-9][a-z0-9+.:-]{0,99}', package):
                packages[path] = package
        if not packages:return {}
        versions = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${binary:Package}\t${Version}\n', '--', *sorted(set(packages.values()))],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=2, check=False,
            env={'PATH':'/usr/bin:/bin', 'LANG':'C'})
        by_package = {}
        for line in versions.stdout.decode(errors='replace').splitlines():
            if '\t' in line:
                package, version = line.split('\t',1)
                by_package[package] = version[:100]
                by_package[package.split(':')[0]] = version[:100]
        return {path:by_package.get(package) or by_package.get(package.split(':')[0]) for path,package in packages.items()}
    except (OSError, subprocess.SubprocessError):
        return {}


def _package_version(path):
    return _package_catalog(int(time.monotonic()/120)).get(str(Path(path).resolve()))


def discover() -> list[dict]:
    """Return truthful availability without enabling inventory-only tools."""
    rows = copy.deepcopy(_discover(int(time.monotonic() / 120)))
    for row in rows:
        local = dependency_install.inventory(row['name'])
        if local:
            row['localInstallation'] = local
    return rows


@functools.lru_cache(maxsize=2)
def _discover(cache_bucket: int) -> list[dict]:
    rows = []
    for definition in _DEFINITIONS:
        row = dict(definition)
        path = row["binary"]
        artifact_backed = row["toolId"] == "lab_httpx" and path == str(artifacts.HTTPX)
        if artifact_backed:
            try:
                artifacts.content(path)
                installed = True
            except (OSError, ValueError):
                installed = False
        else:
            installed = _protected_executable(path)
        try:
            if row["toolId"] == "lab_zap":
                import zap_runner
                ready = installed and zap_runner.health(int(time.monotonic()/60))["available"]
            else:
                ready = installed and adapters.available(row["toolId"])
        except (OSError, ValueError):
            ready = False
        version = artifacts.VERSION if installed and artifact_backed else _package_version(path) if installed else None
        if row["toolId"] == "lab_zap" and ready:
            version = zap_runner.health(int(time.monotonic()/60))["version"]
        row.update(
            installed=installed,
            availability="available" if ready else "unavailable",
            version=version,
            versionSource="checksum-pinned reviewed artifact" if artifact_backed and version else "installed package metadata" if version else None,
            executionState="reviewed_adapter" if ready else "blocked",
            verificationStatus="adapter_ready" if ready and version else "verification_pending" if installed else "missing_or_untrusted",
            packageVersion=version,
            targetExpansion="disabled; discovered candidates do not receive authorization",
        )
        rows.append(row)
    for name, path, description, category in _INVENTORY_ONLY:
        installed = _protected_executable(path)
        version = _package_version(path) if installed else None
        rows.append(
            {
                "toolId": None,
                "name": name,
                "binary": path,
                "description": description,
                "categories": [category],
                "targetTypes": ["not applicable until an adapter is reviewed"],
                "permissions": ["not executable through the assessment agent"],
                "installed": installed,
                "availability": "installed_inventory_only" if installed else "unavailable",
                "version": version,
                "versionSource": "installed package metadata" if version else None,
                "packageVersion": version,
                "verificationStatus": "executable_present_version_probe_pending" if installed else "missing_or_untrusted",
                "working": None,
                "compatibility": "runtime verification pending" if installed else "unknown",
                "installationStatus": "present" if installed else "requires_installation_review",
                "executionState": "inventory_only" if installed else "unavailable",
                "timeoutSeconds": None,
                "executionConfiguration": None,
                "outputParser": None,
                "errorClassification": [],
                "scopeRequirements": ["execution is disabled until a reviewed typed adapter exists"],
                "evidenceHandling": "no execution or evidence is produced by inventory discovery",
                "targetExpansion": "disabled",
            }
        )
    return rows
