"""Dynamic protected executable + dpkg metadata inventory, without executing tools."""
import functools,json,os,stat,subprocess,time
from pathlib import Path
import registry
import recon_registry
from cli_profiles import profiles,protected
NAMES={
 'Reconnaissance':'amass assetfinder whatweb wafw00f', 'OSINT':'theharvester sherlock', 'DNS':'dig whois subfinder', 'Network scanning':'nmap masscan rustscan', 'Web security':'nuclei httpx curl wget ffuf gobuster feroxbuster nikto testssl testssl.sh sslscan sqlmap', 'Proxy analysis':'burpsuite zaproxy', 'Exploitation frameworks':'msfconsole msfrpcd', 'Wireless assessment':'aircrack-ng airodump-ng', 'Password auditing':'john hashcat hydra', 'Forensics':'binwalk exiftool volatility vol yara', 'Reverse engineering':'ghidra radare2', 'Binary analysis':'objdump readelf strings', 'Traffic analysis':'wireshark tshark tcpdump netcat nc socat', 'Cloud security':'prowler pacu', 'Container security':'trivy docker', 'Vulnerability analysis':'semgrep lynis', 'General Linux utilities':'id whoami uname bash cat printf'}
CATEGORY={n:k for k,v in NAMES.items()for n in v.split()}
@functools.lru_cache(maxsize=2)
def snapshot(bucket):
 # Keep aliases visible, count canonical paths separately; neither count is a security-tool count.
 executable=registry._inventory()
 for directory in registry._DIRECTORIES:
  try:entries=Path(directory).iterdir()
  except OSError:continue
  for p in entries:
   try:executable.setdefault(p.name,protected(p))
   except (ValueError,OSError):pass
 metadata={};r=subprocess.run(['/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Section}\t${binary:Summary}\t${Depends}\n'],capture_output=True,timeout=8,env={'PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL)
 for line in r.stdout.decode(errors='replace').splitlines():
  parts=line.split('\t',4)
  if len(parts)>=4:metadata[parts[0].split(':')[0]]=parts[1:]
 # Bulk ownership metadata uses dpkg's installed file lists, never runs discovered binaries.
 owners={};info=Path('/var/lib/dpkg/info')
 for p in info.glob('*.list'):
  package=p.name[:-5].split(':')[0]
  try:
   for line in p.read_text(errors='replace').splitlines():
    if line.startswith(('/usr/bin/','/usr/sbin/','/usr/share/')):owners.setdefault(line,package)
  except OSError:pass
 rows=[]
 for name in sorted(set(executable)|set(CATEGORY)):
  path=executable.get(name);package=owners.get(path or '')or owners.get('/usr/bin/'+name);meta=metadata.get(package,[]);category=CATEGORY.get(name,'General Linux utilities');profileIds=[]
  native='lab_'+name in __import__('lab').BINARIES
  rows.append({'name':name,'installed':bool(path),'path':path,'package':package,'version':meta[0]if meta else None,'versionSource':'installed dpkg package'if meta else'not observed','description':meta[2][:300]if meta else 'No installed package description found','packageSection':meta[1]if meta else None,'category':category,'interfaceTypes':(['native MCP']if native else[])+(['CLI']if path else[])+(['API/RPC']if name in ['msfconsole','burpsuite','zaproxy']else[]),'profileIds':profileIds,'executionState':'reviewed adapter'if native else'reviewed local profile; dedicated worker required'if profileIds else'operator-only'if path else'unavailable','validationState':'discovered_not_tested','lastTestResult':None,'privilegeRequirements':'Profile-dependent; no elevation granted','dependencies':meta[3]if len(meta)>3 else'No dependency metadata observed','serviceStatus':'not probed','securityClassification':'known security-tool entry'if name in CATEGORY and category!='General Linux utilities'else'unclassified executable'})
 return rows

def successful_execution(receipt):
 return (isinstance(receipt,dict) and receipt.get('status')=='complete'
         and type(receipt.get('exitCode'))is int and receipt['exitCode']==0
         and receipt.get('validationState')=='reviewed_profile_execution_tested'
         and receipt.get('executionUid')==996)

def discover(query='',category='',offset=0,limit=100):
 if not isinstance(query,str)or len(query)>100 or not isinstance(category,str)or type(offset)is not int or not 0<=offset<=20000 or type(limit)is not int or not 1<=limit<=100:raise ValueError('invalid capability query')
 rows=[dict(r)for r in snapshot(int(time.monotonic()/120))]
 approved=profiles('/etc/hexbounty-ai/profiles');by_executable={}
 for name,value in approved.items():
  path=str(Path(value['executable']).resolve())
  by_executable.setdefault(path,[]).append(name)
  if not any(row.get('path') and str(Path(row['path']).resolve())==path for row in rows):
   rows.append({'name':Path(path).name,'path':path,'installed':True,'description':'Administrator-reviewed local metadata profile',
                'category':value.get('category','General Linux utilities'),'interfaceTypes':['CLI'],'profileIds':[],
                'version':None,'versionSource':'not observed','securityClassification':'unclassified executable',
                'validationState':'discovered_not_tested','lastTestResult':None})
 for row in rows:
  row['profileIds']=by_executable.get(str(Path(row['path']).resolve()),[])if row.get('path')else[]
  row['executionState']='reviewed adapter'if 'native MCP'in row['interfaceTypes']else'reviewed local profile; dedicated worker required'if row['profileIds']else'operator-only'if row['installed']else'unavailable'
 cache=Path.home()/'.config/hexbounty/kali-host-agent/labs/capability-tests.json'
 try:tests=json.loads(cache.read_text())if cache.exists()else{}
 except (OSError,ValueError):tests={}
 for row in rows:
  if row.get('path')in tests:
   row['lastTestResult']=tests[row['path']]
   row['validationState']='reviewed_profile_execution_tested'if successful_execution(tests[row['path']])else'execution_failed_or_unverified'
 for row in rows:
  states=['DISCOVERED']
  if row['installed']:states.append('INSTALLED')
  if row['installed']and (row['profileIds']or 'native MCP'in row['interfaceTypes']):states.append('CONFIGURED')
  if successful_execution(row.get('lastTestResult')):states.append('EXECUTION_TESTED')
  if not row['installed']or (not row['profileIds']and 'native MCP'not in row['interfaceTypes']):states.append('BLOCKED')
  row['readinessStates']=states;row['connectionState']='NOT_PROBED';row['readinessNote']='CONNECTED requires a separate authenticated connection receipt; BLOCKED refers to reviewed AI execution.'
 filtered=[r for r in rows if (not category or r['category']==category)and query.lower()in (r['name']+' '+r['description']).lower()]
 return {'reviewedProfiles':sorted(approved),'total':len(filtered),'discoveredExecutableNames':sum(r['installed']for r in rows),'uniqueExecutablePaths':len({r['path']for r in rows if r['installed']}),'installedKnownSecurityEntries':sum(r['installed']and r['securityClassification']=='known security-tool entry'for r in rows),'actuallyTestedCount':len({r['path']for r in rows if r['installed']and successful_execution(tests.get(r['path']))}),'tools':filtered[offset:offset+limit],'categories':list(NAMES),'reconnaissanceRegistry':recon_registry.discover(),'note':'Executable names/aliases are not installed security-tool counts. Last-test results require execution receipts; discovery never enables tools.'}
