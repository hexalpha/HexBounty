#!/usr/bin/env python3
"""Fixed rootless owned-loopback fixtures. Never resets or removes existing data."""
import json,os,secrets,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
PRIVATE=Path.home()/'.local/share/hexbounty/phase90-labs'
IMAGES={'nginx':'nginx@sha256:713fc2ebfd92e8217db451477182ee91944b123d2b1ee9fd5a8c6e91ca6c3a11','dvwa':'ghcr.io/digininja/dvwa@sha256:8029450682bd70e2e8cd1ffe8e46dd1885ff2a913296091cebfa8ba0a7d36498','db':'mariadb@sha256:d769e37960821dfdcf096954f6e7ac89f747e116c1bba98e48edd265dfc7deae','webgoat':'local/hexbounty-owned-webgoat:v9-health'}
def docker(*args,check=True):return subprocess.run(['docker','--context','rootless',*args],capture_output=True,text=True,check=check)
def inspect(kind,name):
 r=docker(kind,'inspect',name,check=False)
 return json.loads(r.stdout)[0]if r.returncode==0 else None
def network(name,internal):
 current=inspect('network',name)
 if current:
  assert current.get('Labels',{}).get('com.hexbounty.fixture')=='v9'and current.get('Internal')is internal,'refuse unrelated or nonisolated network';return
 docker('network','create',*( ['--internal']if internal else []),'--label','com.hexbounty.fixture=v9',name)
def container(name,image,network_name,args):
 current=inspect('container',name)
 if current:assert current['Config'].get('Labels',{}).get('com.hexbounty.fixture')=='v9','refuse unrelated container'
 else:docker('create','--name',name,'--label','com.hexbounty.fixture=v9','--network',network_name,*args,image)
 current=inspect('container',name)
 if current['State']['Status']!='running':docker('start',name)
def edge(kind,upstream,port):
 name='hexbounty-v9-'+kind+'-edge';internal='hexbounty-v9-'+kind+'-internal';network('hexbounty-v9-owned-edge',False)
 config=ROOT/('nginx.'+kind+'.conf');config.write_text((ROOT/'nginx.local.conf').read_text().replace('hexbounty-v9-owned-juice:3000',upstream+':'+str(port)))
 if not inspect('container',name):
  docker('create','--name',name,'--label','com.hexbounty.fixture=v9','--network','hexbounty-v9-owned-edge','-p','127.0.0.1::8080','--user','101:101','--read-only','--tmpfs','/tmp:rw,noexec,nosuid,size=32m','--memory','128m','--cpus','.5','--pids-limit','32','--cap-drop','ALL','--security-opt','no-new-privileges:true','-v',str(config)+':/etc/nginx/nginx.conf:ro',IMAGES['nginx']);docker('network','connect',internal,name)
 container(name,IMAGES['nginx'],'hexbounty-v9-owned-edge',[])
 return docker('port',name,'8080').stdout.strip()
def main():
 assert os.geteuid()!=0;assert any('rootless'in s for s in json.loads(docker('info','--format','{{json .SecurityOptions}}').stdout))
 PRIVATE.mkdir(parents=True,mode=0o700,exist_ok=True);secrets_file=PRIVATE/'credentials.json'
 if not secrets_file.exists():secrets_file.write_text(json.dumps({'dbPassword':secrets.token_urlsafe(24),'dbRootPassword':secrets.token_urlsafe(24),'webgoatUser':'hexv9_'+secrets.token_hex(4),'webgoatPassword':secrets.token_urlsafe(24)}));secrets_file.chmod(0o600)
 assert secrets_file.stat().st_mode&0o077==0;credentials=json.loads(secrets_file.read_text())
 for filename,values in [('database.env',{'MYSQL_DATABASE':'dvwa','MYSQL_USER':'dvwa','MYSQL_PASSWORD':credentials['dbPassword'],'MYSQL_ROOT_PASSWORD':credentials['dbRootPassword']}),('dvwa.env',{'DB_SERVER':'hexbounty-v9-dvwa-db','DB_DATABASE':'dvwa','DB_USER':'dvwa','DB_PASSWORD':credentials['dbPassword']})]:
  path=PRIVATE/filename;fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
  with os.fdopen(fd,'w')as f:f.write('\n'.join(k+'='+v for k,v in values.items())+'\n')
 network('hexbounty-v9-dvwa-internal',True);network('hexbounty-v9-webgoat-internal',True)
 common=['--cap-drop','ALL','--security-opt','no-new-privileges:true']
 container('hexbounty-v9-dvwa-db',IMAGES['db'],'hexbounty-v9-dvwa-internal',common+['--cap-add','CHOWN','--cap-add','DAC_OVERRIDE','--cap-add','SETUID','--cap-add','SETGID','--memory','512m','--cpus','.5','--pids-limit','128','--env-file',str(PRIVATE/'database.env')])
 container('hexbounty-v9-dvwa',IMAGES['dvwa'],'hexbounty-v9-dvwa-internal',common+['--cap-add','SETUID','--cap-add','SETGID','--memory','256m','--cpus','.5','--pids-limit','64','--env-file',str(PRIVATE/'dvwa.env')])
 container('hexbounty-v9-webgoat',IMAGES['webgoat'],'hexbounty-v9-webgoat-internal',common+['--memory','1536m','--cpus','1','--pids-limit','192','-e','JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=2 -Xmx768m'])
 ports={'dvwa':edge('dvwa','hexbounty-v9-dvwa',80),'webgoat':edge('webgoat','hexbounty-v9-webgoat',8080)}
 record={'ports':ports,'images':IMAGES,'appEgress':'internal networks only','ingress':'loopback edge only','hostDataMounted':False,'dataReset':False};(ROOT/'native-runtime.json').write_text(json.dumps(record,indent=2)+'\n');print(json.dumps(record))
if __name__=='__main__':main()
