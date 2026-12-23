#!/usr/bin/python3
"""Fixed browser executable wrapper: kill Chromium if its Node owner exits."""
import ctypes
import os
import signal
import sys
parent=os.getppid()
if ctypes.CDLL(None).prctl(1,signal.SIGKILL,0,0,0) or os.getppid()!=parent:raise SystemExit(125)
os.execve('/usr/lib/chromium/chromium',['/usr/lib/chromium/chromium',*sys.argv[1:]],dict(os.environ))
