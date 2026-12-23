"""Observed assessment coverage; installation and scan completion are separate facts."""
PHASES=[('reconnaissance',{'lab_subfinder','lab_dig','lab_whois'}),
        ('service_enumeration',{'lab_naabu','lab_nmap'}),
        ('web_enumeration',{'lab_curl','lab_httpx','lab_whatweb','lab_web','lab_browser','lab_ffuf','lab_feroxbuster'}),
        ('vulnerability_assessment',{'lab_openssl','lab_nuclei','lab_zap'}),
        ('controlled_validation',{'lab_train','lab_sqlmap','lab_replay','lab_privileged'})]

def phase(tool):
    return next((name for name,tools in PHASES if tool in tools),'environment')

def summarize(scope,capabilities,operations):
    current=[op for op in operations if scope and op.get('scopeId')==scope['scopeId']]
    rows=[]
    for cap in capabilities:
        tool=cap['name'];attempts=[op for op in current if op['tool']==tool]
        status=attempts[-1]['status']if attempts else 'pending'if cap.get('available')and cap.get('scopePermitted')else 'unavailable'if not cap.get('available')else 'not_authorized'
        reason=''if attempts else 'Ready within approved scope'if status=='pending'else 'Tool unavailable on the Kali host'if status=='unavailable'else 'Not included in this task authorization'
        rows.append({'authorized':bool(cap.get('scopePermitted')),'tool':tool,'phase':phase(tool),'status':status,'reason':reason,'operationIds':[op['id']for op in attempts]})
    phases=[]
    for name,_ in PHASES:
        selected=[row for row in rows if row['phase']==name and row['authorized']]
        status='not_authorized'if not selected else 'complete'if all(row['status']=='complete'for row in selected)else 'running'if any(row['status']=='running'for row in selected)else 'pending'if any(row['status']=='pending'for row in selected)else 'needs_review'
        phases.append({'phase':name,'status':status,'tools':[row['tool']for row in selected]})
    return {'phases':phases,'tools':rows,'completed':sum(row['status']=='complete'for row in rows),'pending':sum(row['status']in ['pending','proposed','approved','running']or row['authorized']and row['status']=='unavailable'for row in rows),'limitation':'Coverage describes approved adapters and retained execution, not proof that all vulnerabilities were found.'}
