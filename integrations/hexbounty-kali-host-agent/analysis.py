"""Deterministic evidence analysis. Observations and hypotheses never grant scope."""
import hashlib
import ipaddress
import json
import re
import ssl
import subprocess
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit


def observe(tool,out,scope,stderr='',exit_code=None):
    result=[]
    if len(out)>65536:return result
    if tool in ['lab_cli','lab_sqlmap']:
        try:
            data=json.loads(out)
            if tool=='lab_cli' and data.get('dedicatedAccount')is True and data.get('executionUid',0)>0:
                result.append({'kind':'cli_execution','profileId':data.get('profileId'),'executionUid':data['executionUid'],'outputSha256':data.get('outputSha256'),'exitCode':data.get('exitCode'),'verification':'actual_dedicated_worker_receipt','vulnerabilityAsserted':False})
            elif tool=='lab_sqlmap':
                result.append({'kind':'sqlmap_observation','physicalRequests':data.get('physicalRequests'),'requestLimit':data.get('requestLimit'),'booleanIndicator':'boolean-based blind'in data.get('result',{}).get('stdout',''),'verification':'analyst_required','vulnerabilityAsserted':False})
        except (ValueError,TypeError):return []
    elif tool in ['lab_ffuf','lab_feroxbuster']:
        for line in out.splitlines():
            try:item=json.loads(line)
            except ValueError:continue
            if not isinstance(item,dict) or not isinstance(item.get('url'),str):continue
            try:
                url=urlsplit(item['url']);port=url.port or 80
            except ValueError:continue
            if (url.scheme!='http' or url.hostname!=scope['targetIp'] or port not in scope['ports']
                    or url.path not in scope.get('paths',[]) or url.username is not None or url.query or url.fragment):continue
            status=item.get('status')
            if type(status)is int and 100<=status<=599:
                result.append({'kind':'redirect_blocked' if 300<=status<400 else 'http_response',
                               'status':status,'port':port,'path':url.path,'verification':'observed','vulnerabilityAsserted':False})
    elif tool=='lab_naabu':
        for line in out.splitlines():
            try:item=json.loads(line)
            except ValueError:continue
            if not isinstance(item,dict) or item.get('ip')!=scope['targetIp']:continue
            port=item.get('port')
            if type(port)is int and port in scope['ports']:
                result.append({'kind':'open_service','port':port,'protocol':'tcp','service':'unknown',
                               'verification':'observed','vulnerabilityAsserted':False})
    elif tool=='lab_nmap':
        try:
            if '<!ENTITY' in out or '<!DOCTYPE' in out.replace('<!DOCTYPE nmaprun>','',1):return []
            for host in ET.fromstring(out).findall('host'):
                if not any(a.get('addr')==scope['targetIp'] for a in host.findall('address')):continue
                for port in host.findall('ports/port'):
                    number=int(port.get('portid','0'));state=port.find('state');service=port.find('service')
                    if number not in scope['ports'] or port.get('protocol')!='tcp' or state is None or state.get('state')!='open':continue
                    record={'kind':'open_service','port':number,'protocol':'tcp','service':service.get('name','unknown') if service is not None else 'unknown','verification':'observed'}
                    if service is not None:
                        for name in ['product','version','extrainfo']:
                            if service.get(name):record[name]=service.get(name)[:200]
                    result.append(record)
        except (ValueError,ET.ParseError):return []
    elif tool=='lab_curl':
        match=re.search(r'^HTTP/\S+ (\d{3})',out)
        if match:
            status=int(match[1]);result.append({'kind':'redirect_blocked' if 300<=status<400 else 'http_response','status':status,'verification':'observed'})
            headers={}
            for line in out.split('\r\n\r\n',1)[0].split('\n\n',1)[0].splitlines()[1:]:
                if ':' in line:
                    key,value=line.split(':',1);headers[key.strip().lower()]=value.strip()[:200]
            for name in ['server','x-powered-by','content-type','strict-transport-security','content-security-policy','x-content-type-options']:
                if name in headers:result.append({'kind':'technology' if name in ['server','x-powered-by'] else 'http_header','name':name,'value':headers[name],'verification':'observed'})
            if status==200:
                for name in ['content-security-policy','x-content-type-options']:
                    if name not in headers:result.append({'kind':'header_not_observed','name':name,'severitySuggestion':'info','confidence':'medium','verification':'manual_review_required','vulnerabilityAsserted':False,'recommendation':'Review application requirements before adding this response header.'})
    elif tool=='lab_openssl':
        match=re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',out,re.S)
        if match:
            try:
                der=ssl.PEM_cert_to_DER_cert(match[0])
                # Fixed parser command, public certificate on stdin, no shell/config.
                import execution
                execution.protected('/usr/bin/openssl')
                parsed=subprocess.run(['/usr/bin/openssl','x509','-noout','-dates','-subject','-issuer','-ext','subjectAltName'],input=match[0].encode(),capture_output=True,timeout=3,env={'PATH':'/usr/bin:/bin','LANG':'C'})
                text=parsed.stdout.decode(errors='replace')[:4096]
                negotiated=re.search(r'New, (TLSv[0-9.]+), Cipher is ([A-Za-z0-9_-]+)',out)
                if negotiated:result.append({'kind':'tls_negotiation','protocol':negotiated[1],'cipher':negotiated[2],'verification':'observed; trust depends on verification result'})
                result.append({'kind':'tls_certificate','sha256':hashlib.sha256(der).hexdigest(),'metadata':text,'trustVerified':exit_code==0,'verification':'verified_tls' if exit_code==0 else 'inspection_only; see exit code and trust errors'})
                expiry=re.search(r'^notAfter=(.+)$',text,re.M)
                if expiry and ssl.cert_time_to_seconds(expiry[1])<time.time():result.append({'kind':'tls_expired','severitySuggestion':'medium','confidence':'high','verification':'manual_review_required','vulnerabilityAsserted':False,'recommendation':'Renew the certificate and verify the intended trust chain.'})
            except (ValueError,OSError,subprocess.SubprocessError):return []
    elif tool=='lab_dig':
        status=re.search(r'status: ([A-Z]+)',out)
        if status:result.append({'kind':'dns_response','status':status[1],'verification':'observed'})
        for line in out.splitlines():
            match=re.fullmatch(r'([^\s]+)\s+\d+\s+IN\s+(A|AAAA|PTR|CNAME|TXT)\s+(.+)',line)
            if not match:continue
            name=match[1].lower().rstrip('.')
            expected=scope.get('targetDomain') or ipaddress.ip_address(scope['targetIp']).reverse_pointer
            if name!=expected.lower().rstrip('.'):continue
            result.append({'kind':'dns_record','name':name,'recordType':match[2],'value':match[3][:300],'verification':'observed','activeScopeExpanded':False})
    elif tool=='lab_whatweb':
        try:
            rows=json.loads(out)
            if not isinstance(rows,list) or len(rows)>8:return []
            for item in rows:
                if not isinstance(item,dict):continue
                target=item.get('target','')
                if not isinstance(target,str):continue
                url=urlsplit(target)
                if (url.scheme!='http' or url.hostname!=scope['targetIp'] or url.port not in scope['ports']
                    or url.port!=scope.get('observedPort',url.port) or url.path!='/' or url.username is not None or url.password is not None or url.query or url.fragment):continue
                status=item.get('http_status')
                if type(status)is not int or not 100<=status<=599:continue
                plugins=item.get('plugins',{})
                server=plugins.get('HTTPServer',{}) if isinstance(plugins,dict) else {}
                strings=server.get('string',[]) if isinstance(server,dict) else []
                result.append({'kind':'redirect_blocked' if 300<=status<400 else 'http_response',
                               'status':status,'verification':'observed','vulnerabilityAsserted':False,'activeScopeExpanded':False})
                if isinstance(strings,list):
                    for value in strings[:4]:
                        if isinstance(value,str):
                            result.append({'kind':'technology','name':'server','value':value[:200],
                                           'verification':'observed','vulnerabilityAsserted':False})
        except (ValueError,TypeError):return []
    elif tool in ['lab_zap','lab_web','lab_browser','lab_replay','lab_train']:
        try:
            data=json.loads(out)
            result.extend(data.get('observations',[])[:24])
            for finding in data.get('findings',[])[:32]:result.append({'kind':'web_finding','webFinding':finding,'severitySuggestion':finding['severitySuggestion'],'confidence':finding['confidence'],'verification':'reviewed_owned_lab_controls' if finding['verificationStatus']=='VERIFIED' else 'analyst_review_required','vulnerabilityAsserted':finding['vulnerabilityAsserted']})
        except (ValueError,KeyError,TypeError):return []
    elif tool in ['lab_httpx','lab_nuclei','lab_subfinder']:
        for line in out.splitlines():
            try:item=json.loads(line)
            except ValueError:continue
            if not isinstance(item,dict):continue
            if tool=='lab_subfinder':
                host=item.get('host','');root=scope.get('targetDomain','')
                import scope as target_scope
                try:name=target_scope.domain(host)
                except ValueError:continue
                if not root or not(name==root or name.endswith('.'+root)) or item.get('source')!='crtsh' or item.get('input',root)!=root:continue
                result.append({'kind':'passive_discovery','name':name,'source':'crtsh','verification':'passive_candidate_only','activeScopeExpanded':False,'vulnerabilityAsserted':False,'wildcardCertificate':item.get('wildcard_certificate')is True,'recommendation':'Obtain separate scope approval before any active test of this discovered name.'})
                continue
            try:
                url=urlsplit(item.get('url' if tool=='lab_httpx' else 'matched-at',''));port=url.port or (443 if url.scheme=='https' else 80)
            except (ValueError,TypeError):continue
            if url.hostname!=scope['targetIp'] or port not in scope['ports'] or url.scheme!='http' or url.path not in ['', '/'] or url.username or url.query:continue
            if tool=='lab_nuclei':
                if item.get('template-id')=='hexbounty-http-observation':result.append({'kind':'http_response','templateId':'http-observation-v1','verification':'observation_only','vulnerabilityAsserted':False})
            elif type(item.get('status_code'))is int:
                status=item['status_code'];result.append({'kind':'redirect_blocked' if 300<=status<400 else 'http_response','status':status,'verification':'observed'})
                if isinstance(item.get('webserver'),str):result.append({'kind':'technology','name':'server','value':item['webserver'][:200],'verification':'observed'})
                for tech in item.get('tech',[])[:20]:
                    if isinstance(tech,str):result.append({'kind':'technology','name':'fingerprint','value':tech[:100],'verification':'fingerprint_candidate'})
    elif tool=='lab_whois' and out.strip():result.append({'kind':'registration_observation','verification':'manual_review_required','vulnerabilityAsserted':False})
    unique={}
    for record in result:
        record['asset']=scope['targetIp']
        if tool in ['lab_curl','lab_httpx','lab_whatweb','lab_openssl','lab_nuclei']:
            record['port']=scope.get('observedPort',scope['ports'][0]);record['path']=scope.get('observedPath','/')
        key=hashlib.sha256(json.dumps(record,sort_keys=True).encode()).hexdigest()
        unique[key]={'correlationId':key,**record}
    return list(unique.values())


def summarize(operations):
    findings={};services=[];technologies=[];dns=[];tls=[];recommendations=[]
    for op in operations:
        result=op.get('result') or {}
        for observation in result.get('observations',[]):
            key=observation.get('correlationId') or hashlib.sha256(json.dumps(observation,sort_keys=True).encode()).hexdigest()
            if key not in findings:
                review=op.get('review') or {}
                findings[key]={'id':'finding:'+key,'observation':observation,'evidenceIds':[],'operationIds':[],'disposition':review.get('disposition','confirmed_observation' if op.get('verified') else 'needs_review'),'severity':review.get('severity',observation.get('severitySuggestion','info')),'confidence':review.get('confidence',observation.get('confidence','medium')),'vulnerabilityConfirmed':False}
            finding=findings[key]
            if result.get('evidenceId') not in finding['evidenceIds']:finding['evidenceIds'].append(result.get('evidenceId'))
            finding['operationIds'].append(op['id'])
            disposition=(op.get('review') or {}).get('disposition','confirmed_observation' if op.get('verified') else 'needs_review')
            if finding['disposition']!=disposition:finding['disposition']='needs_review';finding['classificationConflict']=True
            if observation['kind']=='open_service':services.append(observation)
            if observation['kind']=='technology':technologies.append(observation)
            if observation['kind'].startswith('dns_') or observation['kind']=='passive_discovery':dns.append(observation)
            if observation['kind'].startswith('tls_'):tls.append(observation)
            if observation.get('recommendation'):recommendations.append({'findingId':finding['id'],'evidenceIds':finding['evidenceIds'],'text':observation['recommendation'],'automaticallyExecutable':False})
    failed=[op['id'] for op in operations if op['status'] in ['failed','blocked','needs_review']]
    def unique(items):return list({json.dumps(item,sort_keys=True):item for item in items}.values())
    return {'findings':list(findings.values()),'services':unique(services),'technologies':unique(technologies),'dns':unique(dns),'tls':unique(tls),'recommendations':unique(recommendations),'failedOperationIds':failed,'replanningSuggested':bool(failed),'automaticRetry':False}
