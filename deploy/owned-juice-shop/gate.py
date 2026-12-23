#!/usr/bin/env python3
"""Offline authorization validator only. Never deploys, connects or scans."""
import argparse
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re

POLICY='https://aws.amazon.com/security/penetration-testing/'
OPERATIONS={'bounded-nmap','curl-root','openssl-certificate','reviewed-nuclei-http'}

def timestamp(value):
    if not isinstance(value,str):raise ValueError('explicit timezone-aware timeframe required')
    try:stamp=dt.datetime.fromisoformat(value.replace('Z','+00:00'))
    except ValueError:raise ValueError('explicit timezone-aware timeframe required')from None
    if stamp.tzinfo is None:raise ValueError('timeframe must include a timezone')
    return stamp

def validate(data,phase,now=None):
    if phase not in ['deployment','testing']:raise ValueError('unsupported authorization phase')
    now=now or dt.datetime.now(dt.timezone.utc)
    if not isinstance(data,dict):raise ValueError('authorization must be an object')
    expected=set(json.loads(Path(__file__).with_name('authorization.example.json').read_text()))
    if set(data)!=expected:raise ValueError('authorization fields must match the reviewed schema exactly')
    if data['provider'] not in ['aws-ec2','aws-lightsail'] or data['provider_policy_url']!=POLICY:raise ValueError('provider/service policy has not been reviewed by this preparation')
    reviewed=timestamp(data['policy_reviewed_at'])
    if not dt.timedelta(0)<=now-reviewed<=dt.timedelta(days=7):raise ValueError('provider policy review is stale or future-dated')
    for key in ['provider_account_reference','resource_reference','ownership_evidence_reference','operator_approval_reference']:
        if not isinstance(data[key],str) or not 3<=len(data[key])<=256 or re.search(r'(?i)(password|secret|token|cookie|[\r\n])',data[key]):raise ValueError('ownership/resource/approval references required; never provide credentials')
    if data['deployment_authorized']is not True:raise ValueError('external deployment is not operator-authorized')
    if type(data['notification_required'])is not bool:raise ValueError('provider notification requirements have not been resolved')
    if data['notification_required'] and (not isinstance(data['notification_or_approval_reference'],str)or len(data['notification_or_approval_reference'])<3):raise ValueError('required provider notification/approval evidence is missing')
    if data['includes_c2']is not False or data['includes_stress_or_destructive_testing']is not False:raise ValueError('C2/stress/destructive testing is outside this plan; separate provider requirements apply')
    if not isinstance(data['target_ip'],str):raise ValueError('one literal owned private IPv4 required')
    ip=ipaddress.ip_address(data['target_ip'])
    if ip.version!=4 or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:raise ValueError('one owned, isolated, VPN-reachable private IPv4 required')
    if data['target_domain']:
        if not isinstance(data['target_domain'],str)or not re.fullmatch(r'(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',data['target_domain']):raise ValueError('invalid domain; URLs, paths and redirects are not scope')
    source=ipaddress.ip_network(data['tester_source_cidr'],strict=True)
    if source.version!=4 or source.prefixlen!=32 or source.network_address.is_unspecified or source.network_address.is_multicast:raise ValueError('firewall source must be one exact tester /32')
    if data['ports']!=[8080,8443] or any(type(p)is not int for p in data['ports']):raise ValueError('only the two reviewed application ports are permitted')
    if not isinstance(data['operations'],list)or set(data['operations'])!=OPERATIONS or len(data['operations'])!=len(OPERATIONS):raise ValueError('operation scope differs from the reviewed non-destructive plan')
    start=timestamp(data['starts_at']);end=timestamp(data['expires_at'])
    if not start<=now<end or end-start>dt.timedelta(hours=4):raise ValueError('authorization must be current and bounded to four hours')
    if phase=='testing' and data['testing_authorized']is not True:raise ValueError('deployment authorization is not permission to test')
    return {'authorization_record':'valid-for-'+phase,'target_ip':str(ip),'ports':data['ports'],'network_testing_performed':False,'deployment_performed':False}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('authorization',type=Path);parser.add_argument('--phase',choices=['deployment','testing'],required=True);args=parser.parse_args()
    try:result=validate(json.loads(args.authorization.read_text()),args.phase)
    except (ValueError,TypeError,KeyError,OSError):
        print('BLOCKED: authorization, exact owned scope, current timeframe and provider evidence must pass the documented gate. No deployment or test was performed.')
        return 2
    print(json.dumps(result));print('Offline validation only. Provider authorization and registry compatibility still require review; no execution command is invoked.')
    return 0

if __name__=='__main__':raise SystemExit(main())
