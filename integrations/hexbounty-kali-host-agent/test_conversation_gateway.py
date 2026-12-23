import base64,copy,io,json,unittest
from unittest.mock import Mock,patch
import conversation_gateway as chat
class ConversationTests(unittest.TestCase):
    def setUp(self):
        self.model={'id':'local','vision':False,'contextWindow':4096};self.registry={'local':self.model}
        self.message={'model':'local','messages':[{'role':'system','content':'No tools.'},{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':256}
    def test_conversation_has_no_tool_or_url_authority(self):
        self.assertEqual(chat.validate(self.message,self.registry),self.model)
        for field,value in [('tools',[{'name':'shell'}]),('url','http://example.test'),('target','localhost')]:
            with self.assertRaises(ValueError):chat.validate({**self.message,field:value},self.registry)
        for role in ['tool','function','developer']:
            m=copy.deepcopy(self.message);m['messages'][0]['role']=role
            with self.assertRaises(ValueError):chat.validate(m,self.registry)
    def test_unknown_model_and_budget_fail_closed(self):
        for field,value in [('model','not-configured'),('contextTokens',99999),('maxTokens',99999),('maxTokens',True)]:
            with self.assertRaises(ValueError):chat.validate({**self.message,field:value},self.registry)
        self.assertIs(chat.validate({**self.message,'maxTokens':2048},self.registry),self.model)
        m=copy.deepcopy(self.message);m['messages'][1]['content']='x'*48001
        with self.assertRaises(ValueError):chat.validate(m,self.registry)
    def test_vision_must_be_detected_and_base64_bounded(self):
        m=copy.deepcopy(self.message);m['messages'][1]['images']=[{'data':base64.b64encode(b'image').decode(),'mime':'image/png'}]
        with self.assertRaises(ValueError):chat.validate(m,self.registry)
        self.model['vision']=True;self.assertIs(chat.validate(m,self.registry),self.model)
        m['messages'][1]['images'][0]['data']='!malformed'
        with self.assertRaises(ValueError):chat.validate(m,self.registry)
    def test_inference_destination_is_local_and_credentials_not_in_url(self):
        for url in ['https://example.com','http://user:secret@127.0.0.1','http://127.0.0.1/?token=secret','file:///etc/passwd']:
            with self.assertRaises(ValueError):chat.endpoint(url)
        self.assertEqual(chat.endpoint('http://127.0.0.1:1234/v1').hostname,'127.0.0.1')
    def test_ollama_metadata_detects_vision_and_context(self):
        def fetch(base,path,body=None,headers=None):
            if path=='/api/tags':return {'models':[{'name':'local'}]}
            return {'capabilities':['completion','vision'],'model_info':{'model.context_length':32768}}
        with patch.object(chat,'read_json',side_effect=fetch),patch.object(chat.Path,'exists',return_value=False):
            public,private=chat.models(refresh=True)
            self.assertTrue(public[0]['vision']);self.assertEqual(public[0]['contextWindow'],8192);self.assertNotIn('base',public[0]);self.assertEqual(private['local']['type'],'ollama')
        chat._CACHE=(0,[],{})

class AnswerDecodingTests(unittest.TestCase):
    def test_incremental_json_answer_handles_split_escapes_and_unicode(self):
        answer='Owned answer: "code"\nUnicode 中 😀 and \\path'
        raw=json.dumps({'answer':answer},ensure_ascii=True)
        for stop in range(len(raw)+1):
            prefix=chat.answer_prefix(raw[:stop]);self.assertTrue(answer.startswith(prefix),(stop,repr(prefix)))
        self.assertEqual(chat.answer_prefix(raw),answer)
    def test_unfinished_wrapper_never_becomes_an_answer(self):
        for raw in ['', '{', '{"answer', '{"answer":']:
            self.assertEqual(chat.answer_prefix(raw),'')

class CompatibleStreamingTests(unittest.TestCase):
    def stream(self,reason):
        data=[{'choices':[{'delta':{'content':'Actual partial answer'},'finish_reason':None}]},{'choices':[{'delta':{},'finish_reason':reason}]}]
        response=io.BytesIO(b''.join(b'data: '+json.dumps(p).encode()+b'\n\n' for p in data)+b'data: [DONE]\n\n');response.status=200
        connection=Mock();connection.getresponse.return_value=response
        with patch.object(chat.http.client,'HTTPConnection',return_value=connection):
            return list(chat.stream({'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128},{'base':'http://127.0.0.1:1234/v1','type':'openai','model':'owned'},lambda:False))
    def test_length_finish_is_not_falsely_reported_complete(self):
        chunks=self.stream('length');self.assertEqual(chunks[0],{'delta':'Actual partial answer'});self.assertEqual(chunks[-1],{'done':True,'truncated':True,'promptTokens':0,'outputTokens':0,'generationNanos':0,'loadNanos':0,'promptEvalNanos':0})
        self.assertEqual(self.stream('stop')[-1],{'done':True,'truncated':False,'promptTokens':0,'outputTokens':0,'generationNanos':0,'loadNanos':0,'promptEvalNanos':0})
    def test_non_text_finish_fails_instead_of_claiming_completion(self):
        for reason in ['content_filter','tool_calls']:
            with self.subTest(reason=reason),self.assertRaises(ValueError):self.stream(reason)

    def test_openai_compatible_nonstreaming_response_is_completed(self):
        class JSONResponse(io.BytesIO):
            status=200
            def getheader(self,name,default=''):
                return 'application/json' if name.lower()=='content-type' else default
        response=JSONResponse(json.dumps({'choices':[{'message':{'content':'Complete JSON answer'},'finish_reason':'stop'}],'usage':{'prompt_tokens':12,'completion_tokens':34}}).encode())
        connection=Mock();connection.getresponse.return_value=response
        with patch.object(chat.http.client,'HTTPConnection',return_value=connection):
            chunks=list(chat.stream({'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128},{'base':'http://127.0.0.1:1234/v1','type':'openai','model':'owned'},lambda:False))
        self.assertEqual(chunks,[{'delta':'Complete JSON answer'},{'done':True,'truncated':False,'promptTokens':12,'outputTokens':34,'generationNanos':0,'loadNanos':0,'promptEvalNanos':0}])

    def test_transport_retry_is_only_before_first_text_delta(self):
        calls=[]
        message={'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128}
        def run(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:raise ConnectionResetError('fixture reset')
            yield {'delta':'single answer'}
            yield {'done':True,'truncated':False}
        with patch.object(chat,'_stream_once',side_effect=run):
            chunks=list(chat.stream(message,{'base':'http://127.0.0.1:1234','type':'ollama','model':'owned'},lambda:False))
        self.assertEqual(len(calls),2)
        self.assertEqual(chunks,[{'delta':'single answer'},{'done':True,'truncated':False}])

    def test_transport_error_after_text_is_not_retried(self):
        calls=[]
        message={'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128}
        def run(*args,**kwargs):
            calls.append(1)
            yield {'delta':'partial'}
            raise ConnectionResetError('fixture reset')
        with patch.object(chat,'_stream_once',side_effect=run):
            chunks=chat.stream(message,{'base':'http://127.0.0.1:1234','type':'ollama','model':'owned'},lambda:False)
            self.assertEqual(next(chunks),{'delta':'partial'})
            with self.assertRaises(ConnectionResetError):next(chunks)
        self.assertEqual(len(calls),1)

    def test_many_chunks_are_accumulated_without_loss(self):
        parts=[{'choices':[{'delta':{'content':str(i)+','},'finish_reason':None}]} for i in range(300)]
        parts.append({'choices':[{'delta':{},'finish_reason':'stop'}]})
        response=io.BytesIO(b''.join(b'data: '+json.dumps(p).encode()+b'\n\n' for p in parts)+b'data: [DONE]\n\n');response.status=200
        connection=Mock();connection.getresponse.return_value=response
        with patch.object(chat.http.client,'HTTPConnection',return_value=connection):
            chunks=list(chat.stream({'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':512},{'base':'http://127.0.0.1:1234/v1','type':'openai','model':'owned'},lambda:False))
        self.assertEqual(''.join(p.get('delta','') for p in chunks),''.join(str(i)+',' for i in range(300)))
        self.assertEqual(chunks[-1]['done'],True)

    def test_empty_stream_is_incomplete(self):
        response=io.BytesIO(b'');response.status=200
        connection=Mock();connection.getresponse.return_value=response
        with patch.object(chat.http.client,'HTTPConnection',return_value=connection),self.assertRaisesRegex(ValueError,'did not complete'):
            list(chat.stream({'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128},{'base':'http://127.0.0.1:1234/v1','type':'openai','model':'owned'},lambda:False))

    def test_unavailable_model_is_reported_without_success(self):
        response=io.BytesIO(b'Unavailable');response.status=503
        connection=Mock();connection.getresponse.return_value=response
        with patch.object(chat.http.client,'HTTPConnection',return_value=connection),self.assertRaisesRegex(ValueError,'unavailable'):
            list(chat.stream({'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128},{'base':'http://127.0.0.1:1234/v1','type':'openai','model':'owned'},lambda:False))

    def test_context_budget_over_model_capacity_fails_before_request(self):
        message={'model':'local','messages':[{'role':'user','content':'Hello'}],'contextTokens':8192,'maxTokens':128}
        registry={'local':{'contextWindow':4096}}
        with self.assertRaisesRegex(ValueError,'context budget'):
            chat.validate(message,registry)

    def test_timeout_is_bounded_and_retried_only_once_before_text(self):
        calls=[]
        def timeout(*args,**kwargs):
            calls.append(1)
            raise TimeoutError('local fixture timeout')
            yield
        message={'messages':[{'role':'user','content':'Hello'}],'contextTokens':4096,'maxTokens':128}
        with patch.object(chat,'_stream_once',side_effect=timeout),self.assertRaises(TimeoutError):
            list(chat.stream(message,{'base':'http://127.0.0.1:1234','type':'ollama','model':'owned'},lambda:False))
        self.assertEqual(len(calls),2)
