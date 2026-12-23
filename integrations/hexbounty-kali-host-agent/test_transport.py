import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import transport

class ExecutionTests(unittest.TestCase):
    def test_operator_receives_initialized_scope_registry(self):
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for name,value in [('token','a'*40),('operator','b'*40),('key','private'),('audit','')]:
                (root/name).write_text(value);(root/name).chmod(0o600)
            server=MagicMock();registry=MagicMock()
            argv=['transport','--cert',str(root/'cert'),'--key',str(root/'key'),'--token',str(root/'token'),'--audit',str(root/'audit'),'--operator-token',str(root/'operator'),'--lab-registry',str(root/'registry')]
            with patch('sys.argv',argv),patch('transport.ThreadingHTTPServer',return_value=server),patch('transport.ssl.SSLContext'),patch('transport.lab.Registry',return_value=registry):
                transport.main()
            self.assertIs(server.terminals.lab,registry)
            self.assertIs(server.executor.lab,registry)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name)/'audit'
        self.audit.touch(mode=0o600)
        self.executor = transport.Executor(self.audit)

    def test_real_identity_and_versions_on_host(self):
        for n, name in enumerate(transport.COMMANDS):
            r=self.executor.run('test_'+str(n),name,{'target':'localhost'})
            self.assertEqual(r['exitCode'],0)
            self.assertEqual(r['executionLocation'],'kali-host')
            self.assertEqual(r['effectiveUid'],os.geteuid())
            self.assertTrue(r['stdout'])
        self.assertEqual(len(self.audit.read_text().splitlines()),6)

    def test_scope_injection_unknown_tools_and_replay_denied(self):
        for name,args in [('sh',{'target':'localhost'}),('kali_id',{'target':'example.com'}),('kali_id',{'target':'localhost','argv':[';sudo']}),('sudo',{})]:
            with self.assertRaises(ValueError):self.executor.run('denied',name,args)
        self.executor.run('one','kali_id',{'target':'localhost'})
        with self.assertRaises(ValueError):self.executor.run('one','kali_id',{'target':'localhost'})

    def test_root_and_writable_binary_denied(self):
        with patch('transport.os.geteuid',return_value=0),self.assertRaises(ValueError):
            self.executor.run('root','kali_id',{'target':'localhost'})
        with patch('transport.os.access',return_value=True),self.assertRaises(ValueError):
            self.executor.run('writable','kali_id',{'target':'localhost'})

    def test_output_limit_and_cancel(self):
        # Injected test adapter only; network service exposes the immutable production set.
        with patch.dict(transport.COMMANDS,{'test_output':('/usr/bin/yes',)}):
            result=self.executor.run('limit','test_output',{'target':'localhost'})
            self.assertLessEqual(len(result['stdout']),transport.MAX_OUTPUT)
            self.assertEqual(result['status'],'output limit exceeded')
        with patch.dict(transport.COMMANDS,{'test_sleep':('/usr/bin/sleep','4')}):
            box=[]
            t=threading.Thread(target=lambda:box.append(self.executor.run('cancel','test_sleep',{'target':'localhost'})))
            t.start()
            for _ in range(100):
                with self.executor.lock:active='cancel' in self.executor.active
                if active:break
                threading.Event().wait(.005)
            self.executor.cancel('cancel');t.join(2)
            self.assertFalse(t.is_alive());self.assertEqual(box[0]['status'],'cancelled')

    def test_discovery_and_no_sensitive_execution_surface(self):
        listed=self.executor.dispatch({'jsonrpc':'2.0','id':'list','method':'tools/list'})
        names=[t['name'] for t in listed['result']['tools']]
        self.assertIn('kali_id',names)
        for bad in ['shell','sudo','apt','nmap','execute_tool']:self.assertNotIn(bad,names)

if __name__=='__main__':unittest.main()

class ModelAdapterTests(unittest.TestCase):
    def test_native_schema_thinking_and_usage_contract(self):
        from unittest.mock import MagicMock
        payload={'model':'hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M','stream':False,'temperature':0,'max_tokens':96,'response_format':{'type':'json_object'},'chat_template_kwargs':{'enable_thinking':False},'messages':[{'role':'system','content':'Select a bounded action'},{'role':'user','content':json.dumps({'allowedTools':['kali_id']})}]}
        opener=MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value=json.dumps({'done':True,'done_reason':'stop','message':{'content':'{"action":"tool","tool":"kali_id","reason":"identity","question":"user"}'},'prompt_eval_count':100,'eval_count':30}).encode()
        with patch('transport.urllib.request.build_opener',return_value=opener):result=transport.model_completion(payload)
        req=opener.open.call_args.args[0];native=json.loads(req.data)
        self.assertEqual(req.full_url,'http://172.18.0.1:11434/api/chat')
        self.assertFalse(native['think']);self.assertEqual(native['options']['num_ctx'],2048)
        self.assertEqual(native['format']['properties']['tool']['enum'],['kali_id',''])
        self.assertEqual(result['usage'],{'prompt_tokens':100,'completion_tokens':30})
        self.assertEqual(result['choices'][0]['finish_reason'],'stop')
        payload['tools']=[{'name':'shell'}]
        with self.assertRaises(ValueError):transport.model_completion(payload)

    def test_native_workflow_schema_is_bounded(self):
        from unittest.mock import MagicMock
        payload={'model':'hf.co/lyind/Qwen3-4B-Thinking-2507-heretic-Q4_K_M-GGUF:Q4_K_M','stream':False,'temperature':0,'max_tokens':256,'response_format':{'type':'json_object'},'chat_template_kwargs':{'enable_thinking':False},'messages':[{'role':'system','content':'Plan within scope'},{'role':'user','content':json.dumps({'availableTools':['lab_curl','lab_nmap'],'maxTasks':2})}]}
        opener=MagicMock();opener.open.return_value.__enter__.return_value.read.return_value=json.dumps({'done':True,'done_reason':'stop','message':{'content':'{"steps":[],"summary":"stop"}'},'prompt_eval_count':100,'eval_count':30}).encode()
        with patch('transport.urllib.request.build_opener',return_value=opener):transport.model_completion(payload)
        native=json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(native['format']['properties']['steps']['maxItems'],2)
        self.assertFalse(native['format']['properties']['steps']['items']['additionalProperties'])
        self.assertEqual(native['format']['properties']['steps']['items']['properties']['tool']['enum'],['lab_curl','lab_nmap'])

    def test_fixed_timeout_kills_child(self):
        with tempfile.TemporaryDirectory() as folder:
            audit=Path(folder)/'audit';audit.touch(mode=0o600)
            e=transport.Executor(audit)
            with patch.dict(transport.COMMANDS,{'test_timeout':('/usr/bin/sleep','4')}),patch('transport.EXECUTION_TIMEOUT',.01):
                r=e.run('timeout','test_timeout',{'target':'localhost'})
                self.assertEqual(r['status'],'timeout');self.assertNotEqual(r['exitCode'],0)
