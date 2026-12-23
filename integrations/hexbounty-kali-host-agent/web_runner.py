"""Fixed reviewed website adapters; no caller URLs, flags or executable paths."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import execution
from web_engine import Engine,public_url,digest

TOOLS={'lab_zap','lab_web','lab_browser','lab_replay','lab_train'}

from browser_artifacts import save_screenshot

def interactive(engine):
    execution.protected('/usr/bin/node');execution.protected('/usr/lib/chromium/chromium');execution.protected('/usr/bin/python3')
    import browser_broker
    lock=engine.client.registry.parent/'browser.lock'
    with open(lock,'a') as lease:
        os.chmod(lock,0o600)
        try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('single-browser resource budget busy')from None
        data=browser_broker.run(engine)
    screenshot=data.pop('screenshot',None);artifacts=data.pop('previewArtifacts',[])+save_screenshot(engine,screenshot)
    import lab_catalogue
    lab_catalogue.browser_completion(engine,data)
    engine.observations.append({'kind':'web_browser','endpoint':public_url(engine.client.config['url']),'data':data,'verification':'actual interactive Playwright actions; every HTTP request broker-validated'})
    result=engine.result();result['artifacts']=artifacts;result['browserCompletionUncertain']=any(r.get('method')=='POST'and not r.get('status')for r in engine.client.requests);result['browserPolicy']={'targetJavaScriptExecuted':True,'thirdPartyRequestsAllowed':False,'networkDeniedByKernel':True,'brokerValidated':True};return result

def browser(engine):
    if engine.client.config.get('browser',{}).get('enabled'):return interactive(engine)

    record,html=engine.client.fetch(engine.client.config['url']);engine.inspect(engine.client.config['url'],record,html)
    if record.get('errorType'):return engine.result()
    if record.get('status')!=200:raise ValueError('browser requires an approved successful HTML response')
    lock=engine.client.registry.parent/'browser.lock'
    with open(lock,'a') as lease:
        os.chmod(lock,0o600)
        try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise ValueError('single-browser resource budget busy')from None
        execution.protected('/usr/bin/node');execution.protected('/usr/lib/chromium/chromium');execution.protected('/usr/bin/python3')
        with engine.client.db() as db:private_row=db.execute('SELECT headers FROM web_inputs WHERE scope_id=?',(engine.client.scope_id,)).fetchone()
        if private_row:
            for value in json.loads(private_row[0]).values():
                for secret in [value,*[part.split('=',1)[-1].strip() for part in value.split(';')],value.removeprefix('Bearer ')]:
                    if len(secret)>=4:html=html.replace(secret,'[REDACTED]')
        html=execution.redact(html)
        payload={'html':html,'capture':engine.client.config.get('captureScreenshot',False)}
        run=subprocess.run(['/usr/bin/python3',str(Path(__file__).with_name('browser_guard.py'))],input=json.dumps(payload).encode(),capture_output=True,timeout=15)
        if run.returncode:raise ValueError('offline browser unavailable (exit '+str(run.returncode)+'); kernel isolation is never disabled')
        if len(run.stdout)>600000:raise ValueError('browser output limit exceeded')
        data=json.loads(run.stdout);screenshot=data.pop('screenshot',None);artifacts=[]
        artifacts=save_screenshot(engine,screenshot)
        # DOM/console strings remain untrusted data and are never passed as model instructions.
        engine.observations.append({'kind':'web_browser','endpoint':public_url(engine.client.config['url']),'data':data,'verification':'offline DOM inspection of a scope-validated fetched response; target JavaScript disabled'})
        result=engine.result();result['artifacts']=artifacts;return result

def main():
    if len(sys.argv)not in [4,5] or sys.argv[3]not in TOOLS:raise ValueError('fixed website adapter invocation required')
    registry=Path(sys.argv[1])
    if registry.is_symlink() or registry.stat().st_uid!=os.geteuid() or registry.stat().st_mode&0o077:raise ValueError('private owned registry required')
    engine=Engine(registry,sys.argv[2]);tool=sys.argv[3]
    engine.browser_action_ids=json.loads(sys.argv[4]) if len(sys.argv)==5 else None
    import zap_runner
    result=zap_runner.scan(engine) if tool=='lab_zap' else browser(engine) if tool=='lab_browser' else engine.scan() if tool=='lab_web' else engine.replay() if tool=='lab_replay' else engine.train()
    print(execution.redact(json.dumps(result,separators=(',',':'))))
    if result.get('requests') and not any(r.get('status') for r in result['requests']):
        print('Website unreachable; no verification claimed.',file=sys.stderr);raise SystemExit(2)
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as error:
        print('Website operation stopped: '+execution.redact(str(error))[:180],file=sys.stderr);raise SystemExit(2)
