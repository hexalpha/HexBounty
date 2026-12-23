"""Unprivileged IPC adapter; no approval creation and no arbitrary command API."""
import json,sys
from privileged_client import request
if __name__=='__main__':
 if len(sys.argv)!=2:raise SystemExit(2)
 value=json.loads(sys.argv[1])
 if set(value)!={'identity','operationId'}:raise SystemExit(2)
 try:
  result=request(value['identity'],'execute',operationId=value['operationId']);print(json.dumps(result));raise SystemExit(0 if result.get('status')=='complete'else 1)
 except (OSError,ValueError,KeyError):print(json.dumps({'status':'failed','diagnostic':'Approved capability unavailable, expired, revoked or denied'}));raise SystemExit(1)
