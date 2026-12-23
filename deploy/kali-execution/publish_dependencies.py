#!/usr/bin/python3
"""Stage and publish fixed Go metadata profiles for the dedicated worker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / 'integrations/hexbounty-kali-host-agent'))
import dependency_install

STAGING = PROJECT / 'output/autonomous-vapt-audit/worker-publication'
TOOLS = {
    'gau': ('v2.2.4', 'gau-version', ['--version']),
    'waybackurls': ('v0.1.0', 'waybackurls-help', ['-h']),
}

GUARDS = {
    'cli_guard.py': '03f19a8488ca95ff78ed903aa3d24e142c5261379c53659ffc14f4e816f1df19',
    'terminal_guard.py': '42e10996188212b08188547a18cdc06f54e7b017f86f58193e59a09036b0ae75',
}


def destinations():
    result = {}
    for name, (version, profile, arguments) in TOOLS.items():
        binary = Path('/opt/hexbounty-tools') / (name + '-' + version) / name
        result[name] = (binary, 0o755)
        result[profile + '.json'] = (Path('/etc/hexbounty-ai/profiles') / (profile + '.json'), 0o644)
    result.update({name: (Path("/opt/hexbounty-ai") / name, 0o644) for name in GUARDS})
    return result


def stage():
    STAGING.mkdir(parents=True, exist_ok=True, mode=0o700)
    files = []
    for name, (version, profile, arguments) in TOOLS.items():
        receipt = dependency_install.inventory(name)
        if not receipt or receipt.get('status') != 'verified' or receipt.get('version') != version:
            raise ValueError('verified pinned installation required for ' + name)
        binary = STAGING / name
        binary.write_bytes(Path(receipt['binary']).read_bytes())
        binary.chmod(0o700)
        target = destinations()[name][0]
        recipe = {'executable': str(target), 'arguments': arguments, 'category': 'Reconnaissance'}
        (STAGING / (profile + '.json')).write_text(json.dumps(recipe, indent=2) + '\n')
    for name in GUARDS:
        (STAGING / name).write_bytes((PROJECT / 'integrations/hexbounty-kali-host-agent' / name).read_bytes())
    for name, (target, mode) in destinations().items():
        files.append({'source': name, 'target': str(target), 'mode': mode,
                      'sha256': hashlib.sha256((STAGING / name).read_bytes()).hexdigest()})
    plan = {'files': files, 'profiles': [value[1] for value in TOOLS.values()], 'network': 'kernel-denied'}
    (STAGING / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    return plan


def reviewed_files():
    plan = json.loads((STAGING / 'plan.json').read_text())
    allowed = destinations()
    if len(plan['files']) != len(allowed):
        raise ValueError('publication file count mismatch')
    files = []
    seen = set()
    for item in plan['files']:
        name = item['source']
        if name not in allowed or name in seen:
            raise ValueError('unreviewed publication source')
        seen.add(name)
        target, mode = allowed[name]
        source = STAGING / name
        if source.is_symlink() or item['target'] != str(target) or item['mode'] != mode:
            raise ValueError('publication destination mismatch')
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('publication checksum mismatch')
        if name.endswith('.json'):
            tool = next(key for key, value in TOOLS.items() if value[1] + '.json' == name)
            expected = {'executable': str(allowed[tool][0]), 'arguments': TOOLS[tool][2], 'category': 'Reconnaissance'}
            if json.loads(data) != expected:
                raise ValueError('publication profile mismatch')
        files.append((target, mode, data))
    return files


def protected_parent(path, create=False):
    for parent in reversed([path, *path.parents]):
        if not parent.exists() and create:
            parent.mkdir(mode=0o755)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('administrator-protected directory required')


def publish():
    if os.geteuid() != 0:
        raise ValueError('administrator authorization required to publish worker files')
    files = reviewed_files()
    # Validate all existing destinations before publishing any file.
    for target, mode, data in files:
        parent = target.parent
        while not parent.exists():
            if parent.is_symlink():
                raise ValueError('symlink destination forbidden')
            parent = parent.parent
        protected_parent(parent)
        previous = GUARDS.get(target.name)
        current = hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
        if target.is_symlink() or (target.exists() and target.read_bytes() != data and current != previous):
            raise ValueError('existing destination differs; review required')
    for target, mode, data in files:
        protected_parent(target.parent, create=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), mode)
                os.fchown(stream.fileno(), 0, 0)
                os.replace(temporary, target)
            finally:
                temporary.unlink(missing_ok=True)
    return {'status': 'published', 'files': [str(target) for target, _, _ in files]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['stage', 'check', 'install'])
    args = parser.parse_args()
    if args.action == 'stage':
        result = stage()
    elif args.action == 'check':
        result = {'status': 'validated', 'files': [str(target) for target, _, _ in reviewed_files()]}
    else:
        result = publish()
    print(json.dumps(result, indent=2))
