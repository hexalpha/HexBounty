"""Operator CLI for isolated, pinned dependency installation and verification."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time

CATALOG = {
    'gau': {'version': 'v2.2.4', 'module': 'github.com/lc/gau/v2/cmd/gau', 'source': 'https://github.com/lc/gau', 'probe': ['--version']},
    'waybackurls': {'version': 'v0.1.0', 'module': 'github.com/tomnomnom/waybackurls', 'source': 'https://github.com/tomnomnom/waybackurls', 'probe': ['-h']},
    'checkov': {'version': '3.4.5', 'package': 'checkov', 'source': 'https://www.checkov.io/2.Basics/Installing%20Checkov.html', 'probe': ['--version']},
    'semgrep': {'version': '1.186.0', 'package': 'semgrep', 'source': 'https://github.com/semgrep/semgrep', 'probe': ['--version']},
}
ROOT = Path.home() / '.local/share/hexbounty/dependencies'


def save(path, value):
    temporary = path.with_suffix('.tmp')
    with temporary.open('w') as stream:
        os.chmod(temporary, 0o600)
        json.dump(value, stream, indent=2)
        stream.write('\n')
    os.replace(temporary, path)


def run(argv, workspace, env, log, timeout):
    # Logs are file-backed to bound parent memory, and contain only a clean env.
    print(json.dumps({'argv': argv, 'cwd': str(workspace)}), flush=True)
    with log.open('ab') as stream:
        os.chmod(log, 0o600)
        stream.write((json.dumps({'argv': argv, 'startedAt': time.time()}) + '\n').encode())
        stream.flush()
        process = subprocess.Popen(argv, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                   stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    if code:
        raise ValueError('command exited with code ' + str(code))


def install(name):
    if name not in CATALOG:
        raise ValueError('unknown dependency')
    if os.geteuid() == 0:
        raise ValueError('run as the operator user')
    spec = CATALOG[name]
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = ROOT / (name + '-' + spec['version'])
    with (ROOT / (name + '.installation.lock')).open('a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        receipt_path = ROOT / (name + '.json')
        receipt = {'name': name, 'version': spec['version'], 'source': spec['source'],
                   'startedAt': time.time(), 'status': 'installing', 'executionState': 'inventory_only'}
        if destination.exists():
            # Verification below applies to existing installations as well.
            workspace = destination
        else:
            workspace = Path(tempfile.mkdtemp(prefix=name + '-', dir=ROOT))
        log = ROOT / (name + '.log')
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(workspace), 'LANG': 'C.UTF-8',
               'TMPDIR': str(workspace), 'GOMAXPROCS': '2', 'GOTOOLCHAIN': 'local',
               'GOPROXY': 'https://proxy.golang.org', 'GOSUMDB': 'sum.golang.org',
               'GOMODCACHE': str(ROOT / 'go-mod-cache'),
               'PIP_CONFIG_FILE': '/dev/null', 'PIP_DISABLE_PIP_VERSION_CHECK': '1',
               'SEMGREP_SEND_METRICS': 'off', 'SEMGREP_ENABLE_VERSION_CHECK': '0'}
        save(receipt_path, receipt)
        try:
            if not destination.exists():
                if 'module' in spec:
                    env['GOBIN'] = str(workspace / 'bin')
                    run(['/usr/bin/go', 'install', spec['module'] + '@' + spec['version']], workspace, env, log, 600)
                else:
                    run(['/usr/bin/python3', '-m', 'venv', str(workspace / 'venv')], workspace, env, log, 60)
                    run([str(workspace / 'venv/bin/python'), '-m', 'pip', 'install', '--index-url', 'https://pypi.org/simple',
                         spec['package'] + '==' + spec['version']], workspace, env, log, 600)
                # Venv entry points embed their paths, so retain the staging path.
                # A small marker makes the completed installation discoverable.
                destination.mkdir(mode=0o700)
                save(destination / 'location.json', {'workspace': str(workspace)})
            else:
                workspace = Path(json.loads((destination / 'location.json').read_text())['workspace'])
            binary = workspace / ('bin' if 'module' in spec else 'venv/bin') / name
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise ValueError('installed executable missing')
            if 'module' in spec:
                metadata = subprocess.run(['/usr/bin/go', 'version', '-m', str(binary)], capture_output=True,
                                          text=True, timeout=15, env=env, check=True).stdout
                module = spec['module'].removesuffix('/cmd/gau')
                if '\tmod\t' + module + '\t' + spec['version'] + '\t' not in metadata:
                    raise ValueError('Go module version mismatch')
            if 'package' in spec:
                version = subprocess.run([str(workspace / 'venv/bin/python'), '-I', '-c',
                                          'import importlib.metadata; print(importlib.metadata.version("' + name + '"))'],
                                         capture_output=True, text=True, timeout=15, env=env, check=True).stdout.strip()
                if version != spec['version']:
                    raise ValueError('Python package version mismatch')
            run([str(binary), *spec['probe']], workspace, env, log, 30)
            receipt.update(status='verified', binary=str(binary), verifiedAt=time.time(),
                           executableSha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                           verification='executable and version/help probe; Go module build version checked' if 'module' in spec else 'executable and version probe')
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            receipt.update(status='failed', failureType=type(error).__name__, log=str(log))
        save(receipt_path, receipt)
        with (ROOT / (name + '.history.jsonl')).open('a') as history:
            os.chmod(history.name, 0o600)
            history.write(json.dumps(receipt) + '\n')
        return receipt


def inventory(name):
    """Read installation receipts without granting worker execution authority."""
    if name not in CATALOG:
        return None
    path = ROOT / (name + '.json')
    try:
        receipt = json.loads(path.read_text())
        if not isinstance(receipt, dict) or receipt.get('name') != name:
            return None
        if receipt.get('status') == 'verified':
            binary = Path(receipt['binary']).resolve(strict=True)
            if not binary.is_relative_to(ROOT.resolve()) or not os.access(binary, os.X_OK):
                return {'status': 'verification_failed', 'executionState': 'inventory_only'}
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            if digest != receipt.get('executableSha256'):
                return {'status': 'verification_failed', 'executionState': 'inventory_only'}
        return receipt
    except (OSError, ValueError, KeyError, TypeError):
        return None


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['plan', 'install'])
    parser.add_argument('name', choices=sorted(CATALOG))
    args = parser.parse_args()
    result = {'name': args.name, **CATALOG[args.name], 'installationRoot': str(ROOT)} if args.action == 'plan' else install(args.name)
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if result.get('status') == 'failed' else 0)
