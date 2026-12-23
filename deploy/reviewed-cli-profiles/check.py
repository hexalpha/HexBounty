#!/usr/bin/env python3
"""Operator development validation only; never an MCP execution route.
Fixed manifest recipes, existing kernel guards, no target parameters or shell.
Reports the actual UID; these are NOT dedicated-worker acceptance receipts.
"""
import hashlib,json,os,resource,signal,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from cli_profiles import protected
HERE=Path(__file__).resolve().parent
manifest=json.loads((HERE/'manifest.json').read_text())
def recipe(name):
 file=HERE/(name+'.json')
 if file.name not in manifest or hashlib.sha256(file.read_bytes()).hexdigest()!=manifest[file.name]:raise ValueError('recipe not in reviewed manifest')
 value=json.loads(file.read_text());protected(value['executable']);return value
if len(sys.argv)==4 and sys.argv[1]=='--child':
 from terminal_guard import filesystem
 import browser_guard
 value=recipe(sys.argv[2]);workspace=Path(sys.argv[3]).resolve(strict=True)
 resource.setrlimit(resource.RLIMIT_CPU,(8,8));resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576));resource.setrlimit(resource.RLIMIT_NOFILE,(128,128));browser_guard.apply();filesystem(workspace,runtime_paths=['/var/lib/nikto']if value['executable']=='/usr/bin/nikto'else[]);os.chdir(workspace)
 os.execve(value['executable'],[value['executable'],*value['arguments']],{'PATH':'/usr/bin:/bin','HOME':str(workspace),'TMPDIR':str(workspace),'LANG':'C.UTF-8','GOMAXPROCS':'2'})
if len(sys.argv)!=2:raise SystemExit('usage: check.py OUTPUT.json')
results=[]
for filename in manifest:
 name=filename[:-5];start=time.monotonic()
 try:
  value=recipe(name)
  with tempfile.TemporaryDirectory(prefix='hex-profile-check-')as workspace:
   p=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--child',name,workspace],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
   import selectors
   selector=selectors.DefaultSelector();selector.register(p.stdout,selectors.EVENT_READ);raw=b'';reason='process_exit'
   try:
    while selector.get_map():
     if time.monotonic()-start>10 or len(raw)>=32768:
      reason='timeout_or_output_limit';os.killpg(p.pid,signal.SIGKILL);break
     for key,_ in selector.select(.05):
      chunk=os.read(key.fd,4096)
      if chunk:raw=(raw+chunk)[:32768]
      else:selector.unregister(key.fileobj)
    p.wait(timeout=2)
   finally:
    if p.poll()is None:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=2)
    selector.close();p.stdout.close()
   results.append({'profileId':name,'executionUid':os.geteuid(),'exitCode':p.returncode,'status':'passed'if p.returncode==0 and reason=='process_exit' and b'Permission denied'not in raw and b'fatal error'not in raw else'failed','stdout':raw[:32768].decode(errors='replace'),'outputSha256':hashlib.sha256(raw).hexdigest(),'durationMs':round((time.monotonic()-start)*1000),'network':'kernel-denied','dedicatedWorkerAccepted':False})
 except (OSError,ValueError)as e:results.append({'profileId':name,'status':'blocked','reason':type(e).__name__,'dedicatedWorkerAccepted':False})
Path(sys.argv[1]).write_text(json.dumps(results,indent=2)+'\n');print(json.dumps({'passed':sum(r['status']=='passed'for r in results),'failed':sum(r['status']=='failed'for r in results),'blocked':sum(r['status']=='blocked'for r in results),'uid':os.geteuid()}))
