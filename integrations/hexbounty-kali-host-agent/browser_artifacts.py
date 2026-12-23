"""Private checksum-verified browser PNG receipts, shared by final and live captures."""
import base64,hashlib,json,os,time
from web_engine import digest

def save_screenshot(engine,screenshot):
    artifacts=[]
    if screenshot:
        raw=base64.b64decode(screenshot,validate=True)
        if len(raw)>262144 or not raw.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('invalid browser evidence')
        sha=hashlib.sha256(raw).hexdigest();artifact_id=digest(engine.client.scope_id+sha);folder=engine.client.registry.parent/'web-evidence';folder.mkdir(mode=0o700,exist_ok=True);path=folder/(artifact_id+'.png')
        if not path.exists():
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as out:out.write(raw)
        with engine.client.db() as db:
            key=db.execute('SELECT key FROM scopes WHERE id=?',(engine.client.scope_id,)).fetchone()[0]
            db.execute('INSERT OR IGNORE INTO web_artifacts VALUES(?,?,?,?)',(artifact_id,key,engine.client.scope_id,json.dumps({'path':str(path),'sha256':sha,'operationId':os.environ.get('HEXB_OPERATION_ID'),'bytes':len(raw),'capturedAt':time.time()})))
        artifacts=[{'id':artifact_id,'sha256':sha,'contentType':'image/png','bytes':len(raw),'capturedAt':time.time()}]
    return artifacts

