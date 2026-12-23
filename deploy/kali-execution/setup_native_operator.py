#!/usr/bin/python3
"""Install only the current user's separate human terminal service; no sudo."""
import argparse,json,os,secrets,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def write(path,data):
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'w')as f:f.write(data)
def main():
 p=argparse.ArgumentParser();p.add_argument('--install',action='store_true');args=p.parse_args()
 if os.geteuid()==0:raise SystemExit('Run as the normal local operator, not root')
 home=Path.home();directory=home/'.config/hexbounty/native-operator';state=home/'.local/share/hexbounty/native-operator';unit=home/'.config/systemd/user/hexbounty-native-operator.service'
 cfg={'operatorUid':os.geteuid(),'allowedIdentities':[{'tenant':'phase47','ownerId':2}],'socket':str(state/'run/operator.sock'),'tokenFile':str(directory/'token'),'stateDir':str(state/'state')}
 body=f'''[Unit]
Description=HexBounty explicit human-only native host PTYs
After=default.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 {ROOT}/integrations/hexbounty-kali-host-agent/native_operator.py --config {directory}/config.json
NoNewPrivileges=no
UMask=0077
MemoryMax=512M
CPUQuota=200%
TasksMax=128
KillMode=control-group
TimeoutStopSec=5
Restart=on-failure
[Install]
WantedBy=default.target
'''
 print(json.dumps({'osUid':os.geteuid(),'allowedIdentities':cfg['allowedIdentities'],'unit':str(unit),'changes':'Separate human terminal service only; main MCP/AI restrictions and OS sudo policy unchanged','inputPersistence':False,'rootService':False}))
 if not args.install:return
 if not(directory/'config.json').exists():write(directory/'config.json',json.dumps(cfg,indent=2)+'\n')
 else:
  current=json.loads((directory/'config.json').read_text())
  if current!=cfg:raise SystemExit('Existing operator mapping differs; refusing to replace it')
 if not(directory/'token').exists():write(directory/'token',secrets.token_urlsafe(48)+'\n')
 if unit.exists()and unit.read_text()!=body:raise SystemExit('Existing native terminal unit differs; refusing to replace it')
 if not unit.exists():write(unit,body)
 subprocess.run(['systemctl','--user','daemon-reload'],check=True);subprocess.run(['systemctl','--user','enable','--now','hexbounty-native-operator.service'],check=True)
 print('Installed separate native operator user service; no sudoers/account/AI service changes')
if __name__=='__main__':main()
