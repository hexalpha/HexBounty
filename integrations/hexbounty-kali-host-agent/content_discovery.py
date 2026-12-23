"""Fixed content-discovery inputs with immutable child-process wordlists."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re


def wordlist(directory, paths):
    import scope
    if not isinstance(paths, list) or not 1 <= len(paths) <= 8 or any(not scope.valid_path(path) for path in paths):
        raise ValueError('one to eight explicitly approved paths required')
    payload = ('\n'.join(sorted(set(paths))) + '\n').encode()
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / ('ffuf-' + hashlib.sha256(payload).hexdigest() + '.txt')
    try:
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
    except FileExistsError:
        if target.is_symlink() or target.read_bytes() != payload:
            raise ValueError('approved discovery input changed')
    return str(target)


@contextmanager
def inputs(argv):
    if argv[0] not in ['/usr/bin/ffuf','/usr/bin/feroxbuster']:
        yield argv, ()
        return
    path = Path(argv[argv.index('-w') + 1])
    if path.is_symlink() or not re.fullmatch(r'ffuf-[a-f0-9]{64}\.txt', path.name):
        raise ValueError('unreviewed discovery input')
    with path.open('rb') as stream:
        payload = stream.read(2049)
    if len(payload) > 2048 or hashlib.sha256(payload).hexdigest() != path.name[5:-4]:
        raise ValueError('approved discovery input integrity failed')
    fd = os.memfd_create('hexbounty-ffuf-paths', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, payload)
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        frozen = list(argv)
        frozen[frozen.index('-w') + 1] = '/proc/self/fd/' + str(fd)
        if argv[0]=='/usr/bin/feroxbuster':
            import execution
            execution.protected('/usr/bin/prlimit')
            frozen=['/usr/bin/prlimit','--as=536870912','--cpu=10','--',*frozen]
        yield frozen, (fd,)
    finally:
        os.close(fd)
