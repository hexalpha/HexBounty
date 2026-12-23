#!/usr/bin/env python3
"""Explicit administrator installation; no accounts, units or network changes."""
import hashlib,json,os,shutil,stat,sys,tempfile,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
plan=json.loads((HERE/'installation-plan.json').read_text())
for item in plan['files']:
 source=Path(item['source']);target=Path(item['target'])
 allowed=(target.parent==Path('/etc/hexbounty-ai/profiles')and target.suffix=='.json')or target in [Path('/opt/hexbounty-ai/cli_guard.py'),Path('/opt/hexbounty-ai/terminal_guard.py')]
 if not allowed or source.is_symlink() or hashlib.sha256(source.read_bytes()).hexdigest()!=item['sha256']:raise SystemExit('Unreviewed installation input')
 for parent in [target.parent,*target.parent.parents]:
  info=parent.lstat()
  if not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_mode&0o022:raise SystemExit('Target directory is not administrator protected')
 current=hashlib.sha256(target.read_bytes()).hexdigest()if target.exists()else None
 if target.is_symlink() or current not in [item['previousSha256'],item['sha256']]:raise SystemExit('Existing target changed; review before updating')
print(json.dumps({'metadataProfiles':plan['metadataProfiles'],'targets':[item['target']for item in plan['files']],'changes':'Fixed local version arguments; kernel network denial and worker service restrictions preserved.'}))
if sys.argv[1:]!=['--install']:raise SystemExit(0)
if os.geteuid()!=0:raise SystemExit('Administrator action required; no installation performed')
backup=Path('/var/backups')/('hexbounty-profiles-'+time.strftime('%Y%m%d-%H%M%S'));backup.mkdir(mode=0o700)
for item in plan['files']:
 source=Path(item['source']);target=Path(item['target'])
 if target.exists():shutil.copy2(target,backup/(target.parent.name+'-'+target.name))
 with tempfile.NamedTemporaryFile(dir=target.parent,delete=False)as stream:
  stream.write(source.read_bytes());stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),0o644);os.fchown(stream.fileno(),0,0);temporary=stream.name
 os.replace(temporary,target)
print('Installed reviewed metadata profiles. Existing worker uses them on next request; no service/account changes. Backup: '+str(backup))
