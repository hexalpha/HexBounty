"""ZAP passive analysis of sanitized response headers in a private network namespace."""
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import execution


def runtime():
    jars=sorted(Path('/usr/share/zaproxy').glob('zap-*.jar'))
    if len(jars)!=1:raise ValueError('one system ZAP runtime required')
    for path in ['/usr/bin/java','/usr/bin/unshare',str(jars[0])]:execution.protected(path)
    for addon in ['automation','exim','pscanrules','reports']:
        paths=list(Path('/usr/share/zaproxy/plugin').glob(addon+'-*.zap'))
        if len(paths)!=1:raise ValueError('required ZAP passive add-on unavailable')
        execution.protected(str(paths[0]))
    return jars[0]


def command(root,version=False):
    jar=runtime()
    args=['/usr/bin/unshare','--user','--map-current-user','--net','/usr/bin/java','-Xmx192m','-XX:MaxMetaspaceSize=128m','-XX:ReservedCodeCacheSize=32m','-XX:+UseSerialGC',
          '-XX:ActiveProcessorCount=2','-Djava.awt.headless=true','-Duser.home='+str(root),'-Djava.io.tmpdir='+str(root),'-jar',str(jar)]
    if version:return args+['-dir',str(root/'home'),'-version']
    return args+['-cmd','-silent','-host','127.0.0.1','-dir',str(root/'home'),'-loglevel','ERROR',
                 '-config','api.disablekey=false','-config','api.enabled=false',
                 '-config','autoupdate.checkOnStart=false','-config','autoupdate.downloadNewRelease=false',
                 '-config','autoupdate.installAddonUpdates=false','-autorun',str(root/'plan.yaml')]


def health(bucket=None):
    return runtime_health()


@functools.lru_cache(maxsize=1)
def runtime_health():
    try:
        with tempfile.TemporaryDirectory(prefix='hexb-zap-health-')as folder:
            result=execution.run(command(Path(folder),True),threading.Event(),timeout=18,output_limit=4096)
            version=runtime().stem.removeprefix('zap-')
            ok=result['exitCode']==0 and version in result['stdout']
            return {'available':ok,'version':version if ok else 'unavailable','reason':'' if ok else result['status']+': '+result['stderr'][-300:]}
    except (OSError,ValueError,subprocess.SubprocessError)as error:return {'available':False,'version':'unavailable','reason':type(error).__name__+': '+str(error)[:160]}


def har(record):
    # Bodies, authentication headers, cookie values and personal data are never exported to ZAP.
    headers=[{'name':name,'value':value}for name,value in record['responseHeaders'].items()]
    return {'log':{'version':'1.2','creator':{'name':'HexBounty','version':'1'},'entries':[{
        'startedDateTime':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'time':record.get('durationMs',0),
        'request':{'method':'GET','url':record['url'],'httpVersion':'HTTP/1.1','headers':[],'cookies':[],'queryString':[],'headersSize':-1,'bodySize':0},
        'response':{'status':record['status'],'statusText':'Captured response','httpVersion':'HTTP/1.1','headers':headers,'cookies':[],
                    'content':{'size':0,'mimeType':record['responseHeaders'].get('content-type','text/plain'),'text':''},'redirectURL':'','headersSize':-1,'bodySize':0},
        'cache':{},'timings':{'send':0,'wait':0,'receive':0}}]}}


def scan(engine):
    url=engine.client.config['url'];record,_=engine.client.fetch(url)
    if not record.get('status'):raise ValueError('ZAP requires an actual scoped HTTP response')
    with tempfile.TemporaryDirectory(prefix='hexb-zap-')as folder:
        root=Path(folder);(root/'input.har').write_text(json.dumps(har(record)))
        plan={'env':{'contexts':[{'name':'Authorized captured response','urls':[record['url']]}],
                     'parameters':{'failOnError':True,'failOnWarning':False,'progressToStdout':False}},
              'jobs':[{'type':'import','parameters':{'type':'har','fileName':str(root/'input.har')}},
                      {'type':'passiveScan-wait','parameters':{'maxDuration':1}},
                      {'type':'report','parameters':{'template':'traditional-json','reportDir':str(root),'reportFile':'results.json','displayReport':False}}]}
        (root/'plan.yaml').write_text(json.dumps(plan))
        # The child namespace has no host interfaces or route; ZAP's internal proxy is not exposed on the host.
        result=execution.run(command(root),threading.Event(),timeout=55,output_limit=8192)
        report=root/'results.json'
        if result['exitCode']not in [0,2]or not report.is_file()or report.stat().st_size>2_000_000:raise ValueError('isolated ZAP passive analysis did not produce a bounded report')
        raw=report.read_bytes();data=json.loads(raw);version=str(data.get('@version',''))
        alerts=[]
        for site in data.get('site',[]):
            for item in site.get('alerts',[])[:40-len(alerts)]:
                rule=str(item.get('pluginid',''))
                if not re.fullmatch(r'[0-9]{1,10}',rule):continue
                title=re.sub('<[^>]+>','',str(item.get('name',item.get('alert','ZAP passive indicator'))))[:180]
                risk={'0':'info','1':'low','2':'medium','3':'high'}.get(str(item.get('riskcode')),'info')
                engine.finding('zap_passive',url,title,[record['id']],risk,'medium','POTENTIAL')
                engine.findings[-1].update(sourceTool='lab_zap',remediation=re.sub('<[^>]+>','',str(item.get('solution','Review this passive indicator.')))[:1000])
                alerts.append({'ruleId':rule,'title':title,'severity':risk,'verification':'unverified scanner indicator'})
        engine.observations.append({'kind':'zap_passive','endpoint':record['url'],'version':version,'reportSha256':hashlib.sha256(raw).hexdigest(),
                                    'evidenceId':record['id'],'alerts':alerts,'input':'sanitized response headers only; bodies and credentials omitted',
                                    'activeScan':False,'networkIsolated':True,'verification':'actual ZAP execution; scanner alerts require validation'})
    return engine.result()
