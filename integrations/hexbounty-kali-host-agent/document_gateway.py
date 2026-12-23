"""Fixed, bounded parsers. No arbitrary command, filename, host read, or network API."""
import json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
def run(operation,message):
    if operation not in ('extract','report')or not isinstance(message,dict):raise ValueError('invalid document operation')
    if set(message)!=({'name','data'}if operation=='extract'else{'report'}):raise ValueError('document fields invalid')
    if operation=='extract'and(not isinstance(message['name'],str)or len(message['name'])>160 or not isinstance(message['data'],str)):raise ValueError('invalid document')
    if operation=='report'and(not isinstance(message['report'],dict)or not isinstance(message['report'].get('title'),str)):raise ValueError('invalid report')
    command=['/usr/bin/bwrap','--unshare-all','--new-session','--die-with-parent','--clearenv','--setenv','PATH','/usr/bin','--ro-bind','/usr','/usr','--ro-bind','/lib','/lib']
    if Path('/lib64').exists():command+=['--ro-bind','/lib64','/lib64']
    command+=['--ro-bind',str(ROOT/'deploy/chat-work'),'/opt/hexbounty','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--dir','/home','--chdir','/tmp','/usr/bin/python3','-I','/opt/hexbounty/document_worker.py',operation]
    raw=json.dumps(message).encode()
    result=subprocess.run(command,input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,env={'PATH':'/usr/bin'})
    if result.returncode or len(result.stdout)>5*1024*1024:raise ValueError('Document parsing failed, exceeded budget or is unavailable; encrypted PDFs require decryption')
    return json.loads(result.stdout)
