#!/usr/bin/env python3
"""Validate local bridge inputs without printing private configuration values."""
import json,os,re,socket,stat,struct,sys,zipfile
from pathlib import Path
from urllib.parse import urlsplit

def running_burp_pids(proc=Path('/proc')):
 running=[]
 for node in proc.iterdir():
  try:
   args=(node/'cmdline').read_bytes().split(b'\0')
   runtime=(node/'exe').resolve(strict=True)
   if args and runtime.name=='java'and any(b'burp' in a.lower() and (a.endswith(b'.jar')or a==b'burp.StartBurp')for a in args):running.append(int(node.name))
  except (OSError,ValueError):pass
 return sorted(running)

def check(config,extension):
 p=Path(config)
 if not p.is_absolute() or p.is_symlink() or not p.is_file() or p.stat().st_uid!=os.geteuid() or stat.S_IMODE(p.stat().st_mode)!=0o600:
  raise ValueError('configuration must be an absolute regular file owned by the operator, mode 0600')
 cfg={}
 for line in p.read_text().splitlines():
  if line.strip() and not line.lstrip().startswith(('#','!')):
   key,sep,value=line.partition('=')
   if not sep or key.strip()in cfg:raise ValueError('configuration format invalid')
   cfg[key.strip()]=value.strip()
 if not re.fullmatch(r'[A-Za-z0-9_-]{32,256}',cfg.get('token','')):raise ValueError('token absent or malformed')
 u=urlsplit(cfg.get('origin',''))
 if u.scheme not in ('http','https') or u.hostname!='127.0.0.1' or u.username or u.password or u.query or u.fragment or u.path not in ('','/'):
  raise ValueError('owned loopback origin required')
 port=int(cfg.get('port','8556'))
 if not 1024<=port<=65535:raise ValueError('bridge port outside allowed range')
 with socket.socket() as s:
  s.bind(('127.0.0.1',port))
 with zipfile.ZipFile(extension) as jar:
  classes={n:struct.unpack('>H',jar.read(n)[6:8])[0]for n in jar.namelist()if n.endswith('.class')}
  if not classes or any(v>65 or not n.startswith('HexBountyBridge')for n,v in classes.items()):raise ValueError('JAR must contain only bridge classes targeting Java 21 or below')
 for key in ('JAVA_TOOL_OPTIONS','JDK_JAVA_OPTIONS','_JAVA_OPTIONS'):
  if os.environ.get(key):raise ValueError('unset inherited Java option variables before official launch')
 running=running_burp_pids()
 return {'configPrivate':True,'tokenPresent':True,'loopbackPortAvailable':True,'packagedClassMajors':classes,'runningBurpPids':running}

if __name__=='__main__':
 try:
  result=check(*sys.argv[1:]);print(json.dumps(result))
  if result['runningBurpPids']:raise ValueError('a Burp session is already running; close it normally before launching the official session')
 except (OSError,ValueError,zipfile.BadZipFile,TypeError):
  print('Burp preflight blocked: check private config, Java options, Java 21 JAR, free loopback port and existing Burp session.',file=sys.stderr);sys.exit(1)
