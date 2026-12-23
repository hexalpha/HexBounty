"""Reviewed CLI profiles: fixed argv, environment and kernel-confined execution."""
import hashlib,json,os,re,stat,subprocess,time
from pathlib import Path
# New profiles are operator-installed protected files, never discovered auto-enablement.
BUILTIN={
 'identity':{'executable':'/usr/bin/id','arguments':[],'category':'General Linux utilities'},
 'kernel':{'executable':'/usr/bin/uname','arguments':['-srm'],'category':'General Linux utilities'},
 'sqlmap-version':{'executable':'/usr/bin/sqlmap','arguments':['--version'],'category':'Web security'},
 'nmap-version':{'executable':'/usr/bin/nmap','arguments':['--version'],'category':'Network scanning'},
 'curl-version':{'executable':'/usr/bin/curl','arguments':['--version'],'category':'Web security'},
 'openssl-version':{'executable':'/usr/bin/openssl','arguments':['version'],'category':'Web security'},
 'tshark-version':{'executable':'/usr/bin/tshark','arguments':['--version'],'category':'Traffic analysis'},
 'trivy-version':{'executable':'/usr/bin/trivy','arguments':['--version'],'category':'Container security'},
 'yara-version':{'executable':'/usr/bin/yara','arguments':['--version'],'category':'Forensics'},
 'exiftool-version':{'executable':'/usr/bin/exiftool','arguments':['-ver'],'category':'Forensics'},
}
def protected(path):
 p=Path(path).resolve(strict=True)
 if not p.is_file()or not os.access(p,os.X_OK):raise ValueError('executable missing')
 for node in [p,*p.parents[:-1]]:
  st=node.stat()
  if st.st_mode&0o022 or st.st_uid!=Path('/usr').stat().st_uid or st.st_uid==os.geteuid():raise ValueError('unprotected executable or ancestor')
 if p.stat().st_mode&(stat.S_ISUID|stat.S_ISGID):raise ValueError('setuid/setgid executable forbidden')
 return str(p)
def profiles(directory=None):
 result={k:{**v,'risk':'local-metadata','interface':'CLI','network':'denied','timeoutSeconds':10}for k,v in BUILTIN.items()}
 if directory:
  root=Path(directory)
  if root.exists():
   if root.stat().st_uid!=Path('/usr').stat().st_uid or root.stat().st_uid==os.geteuid() or root.stat().st_mode&0o022:raise ValueError('profile directory must be administrator protected')
   for p in sorted(root.glob('*.json'))[:100]:
    if p.is_symlink()or p.stat().st_uid!=Path('/usr').stat().st_uid or p.stat().st_uid==os.geteuid() or p.stat().st_mode&0o022:raise ValueError('unprotected profile')
    v=json.loads(p.read_text());name=p.stem
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,49}',name)or set(v)!={'executable','arguments','category'}or not isinstance(v['arguments'],list)or len(v['arguments'])>12 or any(not isinstance(a,str)or len(a)>200 or '\x00'in a for a in v['arguments']):raise ValueError('invalid fixed profile')
    # No network rights are granted by an installed profile. It cannot override guard.
    protected(v['executable']);result[name]={**v,'risk':'operator-reviewed-local','interface':'CLI','network':'denied','timeoutSeconds':10}
 return result
def run_profile(name,workspace,profile_dir=None):
 if os.geteuid()==0:raise ValueError('root execution refused')
 profile=profiles(profile_dir).get(name)
 if not profile:raise ValueError('unreviewed profile')
 binary=protected(profile['executable']);started=time.time()
 # Child applies inherited socket/filesystem denial before exec, shell=False.
 guard=Path(__file__).with_name('cli_guard.py')
 p=subprocess.Popen(['/usr/bin/python3',str(guard),str(workspace),name],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HEXB_PROFILE_DIRECTORY':str(profile_dir or '')})
 import selectors,signal
 selector=selectors.DefaultSelector();selector.register(p.stdout,selectors.EVENT_READ);output=b'';reason='process_exit'
 try:
  while True:
   if time.time()-started>profile['timeoutSeconds']or len(output)>=32768:
    reason='timeout'if time.time()-started>profile['timeoutSeconds']else'output_limit';os.killpg(p.pid,signal.SIGKILL);break
   for key,_ in selector.select(.05):
    chunk=os.read(key.fd,4096)
    if chunk:output=(output+chunk)[:32768]
    else:selector.unregister(key.fileobj)
   if p.poll()is not None and not selector.get_map():break
  p.wait(timeout=2)
 finally:
  if p.poll()is None:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=2)
  selector.close();p.stdout.close()
 return {'profileId':name,'executable':binary,'argv':[binary,*profile['arguments']],'executionUid':os.geteuid(),'exitCode':p.returncode,'status':'complete'if p.returncode==0 and reason=='process_exit'else'failed','terminationReason':reason,'durationMs':round((time.time()-started)*1000),'stdout':output.decode(errors='replace'),'outputSha256':hashlib.sha256(output).hexdigest(),'network':'kernel-denied','interface':'CLI','executed':True}
