"""Real installed broker + typed adapter, against one owned loopback fixture.
This is direct operator IPC acceptance; MCP/UI acceptance is recorded separately.
"""
import json,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];D=ROOT/'docs/kali-execution';sys.path[:0]=[str(ROOT/'integrations/hexbounty-kali-host-agent'),str(ROOT/'deploy/chat-work')]
from accept_extra import call
from web_fixture import WebsiteFixture
import lab,privileged_client
run,_=call('/runs',{'program':'Reviewed capability direct kernel acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'One separately approved fixed ICMP echo on owned host loopback; no other privileged operation.','work':{'targetType':'LAB','intensity':'HIGH','objective':'Verify the actual installed single-packet loopback capability and durable receipt.','isolatedLab':True}},(201,));who={'tenant':'phase47','ownerId':2,'runId':run['id']};receipt={'runId':run['id'],'transport':'direct fixed protected operator IPC, not MCP/UI acceptance'}
try:
 with tempfile.TemporaryDirectory()as folder:
  fixture=WebsiteFixture(folder)
  try:
   registry=lab.Registry(Path(folder)/'registry.sqlite',lambda row:None);key=lab.identity(who);scope=fixture.scope();scope['methods']=['lab_privileged'];scope['toolDefaults']={'lab_privileged':{}};scope.pop('webConfig');registry.register(key,scope)
   proposed=privileged_client.operator(registry,{'identity':who,'operation':'propose','parameters':{}});receipt['proposed']=proposed
   try:privileged_client.request(who,'execute',operationId=proposed['id']);raise AssertionError('Unapproved operation unexpectedly executed')
   except ValueError:receipt['unapprovedExecutionDenied']=True
   approved=privileged_client.operator(registry,{'identity':who,'operation':'approve','parameters':{'operationId':proposed['id'],'fingerprint':proposed['fingerprint'],'confirmation':'approve-loopback-icmp-v1'}});receipt['approved']=approved
   op=registry.propose(key,{'tool':'lab_privileged'});registry.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']});done=registry.dispatch_authorized(key,{'operationId':op['id']});receipt['typedAdapter']=done
   assert done['status']=='complete',done['status'];actual=done['result']['privileged'];assert actual['executionUid']not in [0,996,1000]and actual['capNetRaw']and int(actual['effectiveCapabilities'],16)==8192 and actual['noNewPrivileges']==1;assert actual['packetsSent']==actual['packetsReceived']==1 and lab.complete_evidence(done['result'])
   replay=privileged_client.request(who,'execute',operationId=proposed['id']);assert replay['replayed'];assert replay['result']['evidenceChecksum']==actual['evidenceChecksum'];receipt['replayReturnsSameReceipt']=True
  finally:fixture.close()
 print(json.dumps({'actualBrokerUid':actual['executionUid'],'clientUid':done['result']['clientUid'],'capability':'CAP_NET_RAW only','loopbackSent':1,'loopbackReceived':1,'unapprovedDenied':True,'replayNoRedispatch':True}))
finally:(D/'broker-direct-native.json').write_text(json.dumps(receipt,indent=2)+'\n')
