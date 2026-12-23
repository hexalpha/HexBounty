#!/usr/bin/python3
"""Reviewed five-file CAP_NET_RAW broker install. No sudoers/accounts/AI changes."""
import argparse,hashlib,json,os,pwd,stat,subprocess,sys,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];HERE=Path(__file__).resolve().parent
FILES={
 'integrations/hexbounty-privileged-broker/broker.py':('/opt/hexbounty-privileged/broker.py',0o644),
 'deploy/kali-execution/hexbounty-privileged.service':('/etc/systemd/system/hexbounty-privileged.service',0o644),
 'deploy/kali-execution/hexbounty-privileged.socket':('/etc/systemd/system/hexbounty-privileged.socket',0o644),
 'deploy/kali-execution/hexbounty-privileged.tmpfiles':('/etc/tmpfiles.d/hexbounty-privileged.conf',0o644),
 'deploy/kali-execution/privileged-policy.json':('/etc/hexbounty-privileged/policy.json',0o600),
}
def protected_parent(path):
 for parent in [path,*path.parents]:
  if parent.is_symlink():raise ValueError('symlink in protected installation path')
  s=parent.stat()
  if s.st_uid!=0 or s.st_mode&0o022:raise ValueError('administrator-owned non-writable parent required')
def main():
 p=argparse.ArgumentParser();p.add_argument('--install',action='store_true');p.add_argument('--expected-plan-sha256');args=p.parse_args();plan_path=HERE/'privileged-installation-plan.json';raw=plan_path.read_bytes();plan=json.loads(raw);plan_sha=hashlib.sha256(raw).hexdigest()
 if args.install and(args.expected_plan_sha256!=plan_sha or os.geteuid()!=0):raise SystemExit('Administrator and exact reviewed plan hash required; do not send passwords to chat')
 expected={r['source']:r for r in plan['files']}
 if set(expected)!=set(FILES):raise ValueError('installation plan targets differ from fixed allowlist')
 content={}
 for source,(target,mode)in FILES.items():
  path=ROOT/source
  if path.is_symlink()or not path.is_file():raise ValueError('regular reviewed source required')
  blob=path.read_bytes();entry=expected[source]
  if entry['target']!=target or entry['sha256']!=hashlib.sha256(blob).hexdigest()or entry['mode']!=oct(mode):raise ValueError('reviewed source hash/target changed')
  content[target]=(blob,mode)
 if plan['installerSha256']!=hashlib.sha256(Path(__file__).read_bytes()).hexdigest():raise ValueError('installer changed after review')
 print(json.dumps({'planSha256':plan_sha,'capability':'CAP_NET_RAW only','operation':'One ICMP echo to 127.0.0.1 on lo, separate single-use operator approval, maximum two seconds','targets':list(content),'workerOrAccountChanges':False,'sudoersChanges':False,'genericRootExecution':False}))
 if not args.install:return
 policy=json.loads(content['/etc/hexbounty-privileged/policy.json'][0]);assert policy=={'operatorUid':1000,'allowedIdentities':[{'tenant':'phase47','ownerId':2}],'capabilities':['loopback-icmp-v1']};assert pwd.getpwnam('hex').pw_uid==1000
 # Refuse to overwrite any unrelated installation. Same reviewed bytes are idempotent.
 for target,(blob,_)in content.items():
  path=Path(target)
  if path.is_symlink()or(path.exists()and path.read_bytes()!=blob):raise ValueError('existing target differs; no automatic replacement')
 for directory in ['/opt/hexbounty-privileged','/etc/hexbounty-privileged']:
  d=Path(directory)
  if not d.exists():d.mkdir(mode=0o755 if directory.startswith('/opt')else 0o700)
  protected_parent(d)
 for target,(blob,mode)in content.items():
  path=Path(target);protected_parent(path.parent)
  if path.exists():continue
  tmp=path.parent/('.'+path.name+'.'+uuid.uuid4().hex);fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
  with os.fdopen(fd,'wb')as f:f.write(blob);f.flush();os.fsync(f.fileno())
  os.chown(tmp,0,0);os.chmod(tmp,mode);os.replace(tmp,path)
 subprocess.run(['/usr/bin/systemd-analyze','verify','/etc/systemd/system/hexbounty-privileged.service','/etc/systemd/system/hexbounty-privileged.socket'],check=True)
 subprocess.run(['/usr/bin/systemd-tmpfiles','--create','/etc/tmpfiles.d/hexbounty-privileged.conf'],check=True)
 subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True);subprocess.run(['/usr/bin/systemctl','enable','--now','hexbounty-privileged.socket'],check=True)
 print('Installed reviewed single-packet loopback broker. Main MCP, worker, accounts and sudoers unchanged.')
if __name__=='__main__':main()
