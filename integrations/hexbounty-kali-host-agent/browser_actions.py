"""Typed, initially operator-approved browser actions. No scripts or shell arguments."""
import re
from urllib.parse import urlsplit,urlunsplit
import web_scope
TYPES={'navigate','click','fill','press','wait','snapshot','tab','post'}

def target(url,config):
 p=urlsplit(url)
 if len(p.fragment)>120 or any(ord(c)<32 for c in p.fragment):raise ValueError('invalid browser fragment')
 web_scope.safe_request(web_scope.in_scope(urlunsplit((p.scheme,p.netloc,p.path,p.query,'')),config))
 return url

def validate(value,config):
 if value is None:return None
 if not isinstance(value,dict)or set(value)-{'enabled','aiActions','maxActions','actions','postRequests'}or value.get('enabled')is not True or type(value.get('aiActions',False))is not bool or type(value.get('maxActions'))is not int or not 1<=value['maxActions']<=8:raise ValueError('bounded interactive browser policy required')
 posts=value.get('postRequests',[])
 paths=set()
 if not isinstance(posts,list)or len(posts)>4:raise ValueError('at most four exact local-lab POST approvals')
 for post in posts:
  if not isinstance(post,dict)or set(post)!={'path','fields'}or not isinstance(post['path'],str)or not post['path'].startswith('/')or '?'in post['path']:raise ValueError('exact POST path/fields required')
  if post['path']in paths:raise ValueError('duplicate POST approval path')
  paths.add(post['path'])
  target(web_scope.origin_url(config['url'])+post['path'],config)
  if not isinstance(post['fields'],dict)or not 1<=len(post['fields'])<=8 or any(not re.fullmatch('[a-zA-Z][a-zA-Z0-9_-]{0,39}',k)or re.search('(?i)(password|secret|token|csrf|auth|cookie|captcha)',k)or not isinstance(v,str)or not 1<=len(v)<=120 or any(ord(c)<32 for c in v)for k,v in post['fields'].items()):raise ValueError('only exact non-secret test fields may be approved for POST')
 actions=value.get('actions',[])
 if not isinstance(actions,list)or len(actions)>8:raise ValueError('at most eight initially approved browser actions')
 ids=set()
 for a in actions:
  if not isinstance(a,dict)or set(a)-{'id','type','selector','value','url','milliseconds'}or not re.fullmatch('[a-z][a-z0-9_-]{0,31}',a.get('id',''))or a['id']in ids or a.get('type')not in TYPES:raise ValueError('invalid typed browser action')
  ids.add(a['id']);kind=a['type']
  if kind in ['click','fill','press']:
   if not re.fullmatch(r'#[a-zA-Z][a-zA-Z0-9_-]{0,79}',a.get('selector','')):raise ValueError('exact element ID selector required')
  elif 'selector'in a:raise ValueError('selector not supported for this action')
  if kind in ['navigate','tab','post']:target(a.get('url',''),config)
  elif 'url'in a:raise ValueError('URL not supported for this action')
  if kind=='post'and urlsplit(a['url']).path not in paths:raise ValueError('POST action requires initially approved exact fields')
  if kind=='fill':
   text=a.get('value')
   if not isinstance(text,str)or not 1<=len(text)<=120 or any(ord(c)<32 for c in text)or re.search(r'(?i)(password|bearer |secret|api.?key)',text):raise ValueError('approved benign test value required; credentials use private session handoff')
  elif kind=='press':
   if a.get('value')not in ['Enter','Tab','Escape']:raise ValueError('unsupported key')
  elif 'value'in a:raise ValueError('value not supported for this action')
  if kind=='wait':
   if type(a.get('milliseconds'))is not int or not 0<=a['milliseconds']<=1000:raise ValueError('wait is limited to one second')
  elif 'milliseconds'in a:raise ValueError('wait not supported for this action')
 return value

def approved_post(url,body,content_type,scope):
 from urllib.parse import parse_qsl
 import json
 config=scope['webConfig']
 if scope['platform']!='LOCAL_LAB':raise ValueError('POST verification is local-lab only')
 path=urlsplit(target(url,config)).path
 if len(body)>2048:raise ValueError('POST body budget')
 if content_type.split(';')[0]=='application/json':
  pairs=json.loads(body,object_pairs_hook=lambda pairs:pairs)
 else:
  if content_type.split(';')[0]!='application/x-www-form-urlencoded':raise ValueError('unsupported POST content type')
  pairs=parse_qsl(body,keep_blank_values=True)
 if not isinstance(pairs,list)or any(not isinstance(pair,(list,tuple))or len(pair)!=2 for pair in pairs):raise ValueError('flat POST fields required')
 fields=dict(pairs)
 if len(fields)!=len(pairs):raise ValueError('duplicate POST fields forbidden')
 if not any(p['path']==path and p['fields']==fields for p in config.get('browser',{}).get('postRequests',[])):raise ValueError('POST differs from initially approved exact test fields')
 return body
