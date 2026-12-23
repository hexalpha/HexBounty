#!/usr/bin/env python3
"""Offline bundle preflight. Never contacts a registry/provider or deploys."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
from gate import validate

KEYS={'JUICE_SHOP_DIGEST','NGINX_DIGEST','TARGET_BIND_IP'}

def environment(path):
    result={}
    for raw in Path(path).read_text().splitlines():
        line=raw.strip()
        if not line or line.startswith('#'):continue
        if '=' not in line:raise ValueError('invalid environment assignment')
        key,value=line.split('=',1)
        if key not in KEYS or key in result:raise ValueError('unknown or duplicate environment field')
        result[key]=value
    if set(result)!=KEYS:raise ValueError('all reviewed environment fields required')
    return result

def check(env,authorization,phase,now=None):
    approved=validate(authorization,phase,now)
    if set(env)!=KEYS:raise ValueError('unsupported environment fields')
    for name in ['JUICE_SHOP_DIGEST','NGINX_DIGEST']:
        if not isinstance(env[name],str) or not re.fullmatch('[0-9a-f]{64}',env[name]) or env[name]=='0'*64:raise ValueError('reviewed lowercase sha256 digest required without prefix')
    if str(ipaddress.ip_address(env['TARGET_BIND_IP']))!=approved['target_ip']:raise ValueError('published address differs from approved target')
    return {**approved,'environmentMatchesAuthorization':True,'imageDigestsSyntacticallyPinned':True,'registryCompatibilityVerified':False,'remoteTLSVolumeVerified':False,'deploymentPerformed':False}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--env-file',type=Path,required=True);p.add_argument('--authorization',type=Path,required=True);p.add_argument('--phase',choices=['deployment','testing'],required=True);args=p.parse_args()
    try:result=check(environment(args.env_file),json.loads(args.authorization.read_text()),args.phase)
    except (OSError,ValueError,TypeError,KeyError):print('BLOCKED: explicit authorization, exact binding and reviewed digests required; no network action performed.');return 2
    print(json.dumps(result));return 0

if __name__=='__main__':raise SystemExit(main())
