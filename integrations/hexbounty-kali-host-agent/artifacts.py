"""Explicitly approved, checksum-pinned user artifact; never accepts caller trust data."""
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import stat

HTTPX=Path('/path/to/local-hexbounty-state/tools/httpx-v1.9.0')
SHA256='8d0ad504c91aa0b92d07ce17019b9e0b1d175ee254acfb77e340a78f1f41c3ce'
VERSION='v1.9.0'

def content(path):
    if str(path)!=str(HTTPX):return None
    parent=HTTPX.parent.stat()
    if parent.st_uid!=os.geteuid() or parent.st_mode&0o077:raise ValueError('artifact directory must be private')
    fd=os.open(HTTPX,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        meta=os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid!=os.geteuid() or meta.st_mode&0o277 or not 0<meta.st_size<=100_000_000:raise ValueError('artifact must be private, read-only executable code')
        chunks=[]
        while True:
            chunk=os.read(fd,1024*1024)
            if not chunk:break
            chunks.append(chunk)
            if sum(map(len,chunks))>100_000_000:raise ValueError('artifact exceeds reviewed size')
        body=b''.join(chunks)
        if hashlib.sha256(body).hexdigest()!=SHA256:raise ValueError('reviewed artifact checksum mismatch')
        return body
    finally:os.close(fd)

@contextlib.contextmanager
def executable(path):
    body=content(path)
    if body is None:
        yield str(path),()
        return
    fd=os.memfd_create('hexbounty-reviewed-httpx',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        view=memoryview(body)
        while view:
            written=os.write(fd,view);view=view[written:]
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
        yield '/proc/self/fd/'+str(fd),(fd,)
    finally:os.close(fd)
