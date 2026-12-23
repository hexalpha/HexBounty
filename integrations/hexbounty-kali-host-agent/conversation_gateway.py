"""Authenticated conversation inference only: no tool dispatch or target authority."""
import base64,http.client,json,os,socket,ssl,stat,threading,time,urllib.parse,urllib.request
from pathlib import Path
from contextlib import contextmanager
_CACHE=(0,[],{})
DEFAULT='hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M'

def numeric_setting(name,default,minimum,maximum):
    try:value=float(os.environ.get(name,str(default)))
    except ValueError:raise ValueError('invalid local chat setting: '+name)
    if not minimum<=value<=maximum:raise ValueError('local chat setting out of range: '+name)
    return value

def endpoint(value):
    import ipaddress
    u=urllib.parse.urlsplit(value)
    if u.scheme not in ('http','https')or u.username or u.password or u.query or u.fragment:raise ValueError('private inference endpoint required')
    if u.hostname!='localhost':
        ip=ipaddress.ip_address(u.hostname)
        if not(ip.is_loopback or ip.is_private):raise ValueError('local inference endpoint required')
    return u

def read_json(base,path,body=None,headers=None):
    u=endpoint(base);conn=(http.client.HTTPSConnection if u.scheme=='https'else http.client.HTTPConnection)(u.hostname,u.port,timeout=5)
    try:
        data=None if body is None else json.dumps(body).encode()
        conn.request('GET'if data is None else'POST',u.path.rstrip('/')+path,body=data,headers={'Content-Type':'application/json',**(headers or{})})
        r=conn.getresponse();raw=r.read(262145)
        if r.status!=200 or len(raw)>262144:raise ValueError('inference metadata unavailable')
        return json.loads(raw)
    finally:conn.close()

def models(refresh=False):
    global _CACHE
    if not refresh and time.monotonic()-_CACHE[0]<30:return _CACHE[1],_CACHE[2]
    base=os.environ.get('HEXB_CONVERSATION_OLLAMA_URL','http://172.18.0.1:11434');public=[];private={}
    try:
        tags=read_json(base,'/api/tags')
        for row in tags.get('models',[])[:16]:
            name=row['name'];vision=False;context=4096
            try:
                show=read_json(base,'/api/show',{'model':name});vision='vision'in show.get('capabilities',[])
                sizes=[v for k,v in show.get('model_info',{}).items()if k.endswith('.context_length')and type(v)is int]
                if sizes:context=min(max(sizes),int(numeric_setting('HEXB_CHAT_MAX_CONTEXT_TOKENS',8192,1024,8192)))
            except (ValueError,OSError):pass
            item={'id':name,'name':name,'provider':'Ollama','vision':vision,'contextWindow':context,'streaming':True,'default':name==os.environ.get('HEXB_ASSESSMENT_MODEL',DEFAULT)}
            public.append(item);private[name]={'base':base,'type':'ollama','model':name,**item}
    except (ValueError,OSError):pass
    config=Path(os.environ.get('HEXB_CONVERSATION_PROVIDERS',str(Path.home()/'.config/hexbounty/kali-host-agent/chat-providers.json')))
    if config.exists():
        info=config.lstat()
        if config.is_symlink()or info.st_uid!=os.geteuid()or stat.S_IMODE(info.st_mode)!=0o600:raise ValueError('conversation providers must be private')
        if info.st_size>32768:raise ValueError('provider configuration too large')
        for provider in json.loads(config.read_text()).get('providers',[])[:8]:
            endpoint(provider['baseUrl'])
            for row in provider.get('models',[])[:16]:
                key=provider['id']+'/'+row['name'];item={'id':key,'name':row['name'],'provider':provider['id'],'vision':row.get('vision')is True,'contextWindow':min(int(numeric_setting('HEXB_CHAT_MAX_CONTEXT_TOKENS',8192,1024,8192)),max(1024,int(row.get('contextWindow',4096)))),'streaming':True,'default':False}
                public.append(item);private[key]={'base':provider['baseUrl'],'type':'openai','key':provider.get('apiKey',''),'model':row['name'],**item}
    if not public:raise ValueError('no local conversation model is available')
    _CACHE=(time.monotonic(),public,private);return public,private

def validate(message,registry):
    if not isinstance(message,dict)or set(message)!={'model','messages','contextTokens','maxTokens'}:raise ValueError('conversation fields invalid')
    model=registry.get(message['model'])
    if not model:raise ValueError('model is not configured locally')
    if type(message['contextTokens'])is not int or not 1024<=message['contextTokens']<=model['contextWindow']:raise ValueError('context budget invalid')
    max_output=int(numeric_setting('HEXB_CHAT_MAX_OUTPUT_TOKENS',4096,16,4096))
    if type(message['maxTokens'])is not int or not 16<=message['maxTokens']<=max_output:raise ValueError('output budget invalid')
    msgs=message['messages']
    if not isinstance(msgs,list)or not 1<=len(msgs)<=512:raise ValueError('conversation context invalid')
    total=0;image_total=0
    for m in msgs:
        if not isinstance(m,dict)or not set(m)<= {'role','content','images'}or m.get('role')not in ('system','user','assistant')or not isinstance(m.get('content'),str):raise ValueError('conversation message invalid')
        total+=len(m['content'])
        for image in m.get('images',[]):
            if not model['vision']or not isinstance(image,dict)or set(image)!={'data','mime'}or image['mime']not in ('image/png','image/jpeg','image/webp'):raise ValueError('selected model does not support these images')
            raw=base64.b64decode(image['data'],validate=True);image_total+=len(raw)
    if total>48000 or image_total>4*1024*1024:raise ValueError('conversation context exceeds budget')
    return model

def answer_prefix(raw):
    """Decode only complete JSON string characters, including split Unicode escapes."""
    import re
    match=re.match(r'^\s*\{\s*"answer"\s*:\s*"',raw)
    if not match:return ''
    out=[];i=match.end()
    while i<len(raw):
        char=raw[i]
        if char=='"':break
        if char!='\\':out.append(char);i+=1;continue
        if i+1>=len(raw):break
        size=2
        if raw[i+1]=='u':
            if i+6>len(raw):break
            unit=int(raw[i+2:i+6],16);size=6
            if 0xD800<=unit<=0xDBFF:
                if i+12>len(raw):break
                if raw[i+6:i+8]!='\\u':raise ValueError('invalid Unicode pair')
                size=12
        out.append(json.loads('"'+raw[i:i+size]+'"'));i+=size
    return ''.join(out)

def _stream_once(message,model,cancelled):
    u=endpoint(model['base']);conn=(http.client.HTTPSConnection if u.scheme=='https'else http.client.HTTPConnection)(u.hostname,u.port,timeout=5)
    finished=threading.Event()
    def monitor():
        while not finished.wait(.1):
            if cancelled():
                try:conn.sock.shutdown(socket.SHUT_RDWR)
                except (OSError,AttributeError):pass
                return
    timeout=int(numeric_setting('HEXB_CHAT_REQUEST_TIMEOUT_SECONDS',600,30,600))
    watcher=None
    try:
        conn.connect();conn.sock.settimeout(timeout);watcher=threading.Thread(target=monitor,daemon=True);watcher.start()
        messages=message['messages'];headers={'Content-Type':'application/json'};structured=model['type']=='ollama'and'thinking'in model['model'].lower();structured_raw='';sent_answer=''
        if model['type']=='ollama':
            msgs=[{**m,**({'images':[i['data']for i in m['images']]}if m.get('images')else{})}for m in messages]
            payload={'model':model['model'],'messages':msgs,'stream':True,'think':False,'keep_alive':os.environ.get('HEXB_CHAT_KEEP_ALIVE','30m'),'options':{'num_ctx':message['contextTokens'],'num_predict':message['maxTokens'],'temperature':numeric_setting('HEXB_CHAT_TEMPERATURE',.3,0,2),'top_p':numeric_setting('HEXB_CHAT_TOP_P',.9,.01,1),'repeat_penalty':numeric_setting('HEXB_CHAT_REPEAT_PENALTY',1.05,.5,2)}}
            if structured:payload['format']={'type':'object','properties':{'answer':{'type':'string'}},'required':['answer'],'additionalProperties':False}
            path='/api/chat'
        else:
            msgs=[]
            for m in messages:
                content=m['content']
                if m.get('images'):content=[{'type':'text','text':content}]+[{'type':'image_url','image_url':{'url':'data:'+i['mime']+';base64,'+i['data']}}for i in m['images']]
                msgs.append({'role':m['role'],'content':content})
            payload={'model':model['model'],'messages':msgs,'stream':True,'max_tokens':message['maxTokens'],'temperature':numeric_setting('HEXB_CHAT_TEMPERATURE',.3,0,2),'top_p':numeric_setting('HEXB_CHAT_TOP_P',.9,.01,1),'presence_penalty':0};path='/chat/completions'
            if model.get('key'):headers['Authorization']='Bearer '+model['key']
        conn.request('POST',u.path.rstrip('/')+path,body=json.dumps(payload).encode(),headers=headers);response=conn.getresponse()
        if response.status!=200:
            if response.status==400:raise ValueError('Model rejected context or output settings')
            if response.status>=500:raise ValueError('Local model is unavailable')
            raise ValueError('Local model rejected generation')
        content_type=getattr(response,'getheader',lambda name,default='':default)('Content-Type','')
        if 'application/json' in content_type.lower():
            raw=response.read(2*1024*1024+1)
            if len(raw)>2*1024*1024:raise ValueError('inference response exceeds limit')
            result=json.loads(raw)
            if model['type']=='ollama':
                answer=(result.get('message')or{}).get('content','');reason=result.get('done_reason','stop');is_done=result.get('done')is True;prompt_tokens=result.get('prompt_eval_count',0);output_tokens=result.get('eval_count',0);generation_nanos=result.get('eval_duration',0);load_nanos=result.get('load_duration',0);prompt_eval_nanos=result.get('prompt_eval_duration',0)
                truncated=reason in ('length','max_tokens')
            else:
                choice=(result.get('choices')or[{}])[0];answer=(choice.get('message')or{}).get('content','')or'';reason=choice.get('finish_reason');truncated=reason=='length';is_done=reason in ('stop','length');usage=result.get('usage')or{};prompt_tokens=usage.get('prompt_tokens',0);output_tokens=usage.get('completion_tokens',0);generation_nanos=0;load_nanos=0;prompt_eval_nanos=0
            if answer:yield {'delta':answer}
            if not is_done:raise ValueError('model response had no recognized completion marker')
            yield {'done':True,'truncated':truncated,'promptTokens':prompt_tokens,'outputTokens':output_tokens,'generationNanos':generation_nanos,'loadNanos':load_nanos,'promptEvalNanos':prompt_eval_nanos};return
        count=0;started=time.monotonic();done=False;truncated=False;prompt_tokens=0;output_tokens=0;generation_nanos=0;load_nanos=0;prompt_eval_nanos=0
        while not cancelled()and time.monotonic()-started<timeout-5:
            raw=response.readline(65537)
            if not raw:break
            if len(raw)>65536:raise ValueError('inference chunk limit exceeded')
            if model['type']=='openai':
                if not raw.startswith(b'data:'):continue
                raw=raw[5:].strip()
                if raw==b'[DONE]':done=True;yield {'done':True,'truncated':truncated,'promptTokens':prompt_tokens,'outputTokens':output_tokens,'generationNanos':generation_nanos,'loadNanos':load_nanos,'promptEvalNanos':prompt_eval_nanos};break
            part=json.loads(raw)
            usage=part.get('usage')or{};prompt_tokens=usage.get('prompt_tokens',prompt_tokens);output_tokens=usage.get('completion_tokens',output_tokens)
            generation_nanos=part.get('eval_duration',generation_nanos)
            load_nanos=part.get('load_duration',load_nanos);prompt_eval_nanos=part.get('prompt_eval_duration',prompt_eval_nanos)
            if part.get('error'):raise ValueError('local model generation error')
            if model['type']=='openai':
                reason=(part.get('choices')or[{}])[0].get('finish_reason')
                if reason=='length':truncated=True
                elif reason not in (None,'stop'):raise ValueError('local model did not complete a text answer')
            delta=part.get('message',{}).get('content','')if model['type']=='ollama'else(part.get('choices')or[{}])[0].get('delta',{}).get('content','')or''
            count+=len(delta)
            if count>65536:raise ValueError('generation output exceeds limit')
            if structured:
                structured_raw+=delta;answer=answer_prefix(structured_raw);delta=answer[len(sent_answer):];sent_answer=answer
            if delta:yield {'delta':delta}
            if part.get('done'):
                truncated=part.get('done_reason')in ('length','max_tokens')
                if structured and not truncated:
                    result=json.loads(structured_raw)
                    if set(result)!={'answer'}or not isinstance(result['answer'],str)or not result['answer'].strip():raise ValueError('model did not return a complete answer')
                done=True;yield {'done':True,'truncated':truncated,'promptTokens':part.get('prompt_eval_count',0),'outputTokens':part.get('eval_count',0),'generationNanos':part.get('eval_duration',0),'loadNanos':part.get('load_duration',0),'promptEvalNanos':part.get('prompt_eval_duration',0)};break
        if not done:raise ValueError('generation stopped or did not complete')
    finally:
        finished.set();conn.close()
        if watcher:watcher.join(.2)

def stream(message,model,cancelled):
    """Retry a transient transport failure only before any answer text was emitted."""
    attempts=int(numeric_setting('HEXB_CHAT_RETRIES',1,0,1))
    for attempt in range(attempts+1):
        emitted=False
        try:
            for part in _stream_once(message,model,cancelled):
                if part.get('delta'):emitted=True
                yield part
            return
        except (OSError,http.client.HTTPException):
            if emitted or attempt>=attempts or cancelled():raise
