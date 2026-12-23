"""One protected model lease shared by host HTTP workers and browser brokers."""
from contextlib import contextmanager
import fcntl,os
from pathlib import Path
@contextmanager
def lease(path):
 fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
 try:
  if os.fstat(fd).st_uid!=os.geteuid() or os.fstat(fd).st_mode&0o077:raise ValueError('private inference lease required')
  try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
  except BlockingIOError:raise ValueError('host inference concurrency budget busy')from None
  yield
 finally:os.close(fd)
