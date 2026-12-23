#!/usr/bin/env python3
"""Bounded local-only test supervisor. Records signal provenance; never retries."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import uuid


def group_running(group):
    result=[]
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            if path.parent.stat().st_uid!=os.getuid():continue
            fields=path.read_text().rsplit(')',1)[1].split()
            if int(fields[2])==group and fields[0]!='Z':result.append(int(path.parent.name))
        except (OSError,ValueError,IndexError):continue
    return result


def process_identity(pid):
    try:
        root=Path('/proc')/str(pid);fields=(root/'stat').read_text().rsplit(')',1)[1].split()
        try:executable=Path(os.readlink(root/'exe')).name
        except OSError:executable='unavailable'
        return {'pid':pid,'parentPid':int(fields[1]),'processGroup':int(fields[2]),'sessionId':int(fields[3]),'startTicks':fields[19],'state':fields[0],'uid':root.stat().st_uid,'executable':executable}
    except (OSError,ValueError,IndexError):return {'pid':pid,'state':'unavailable'}


def exit_status(result):
    if not result['groupCleanupComplete']:return 1
    reason=result['reason']
    if reason=='supervisor_timeout':return 124
    if reason=='operator_cancel':return 130
    if reason=='external_signal':
        event=next((e for e in result['events'] if e['event']=='received_signal'),None)
        return 128+(event['signal'] if event else signal.SIGTERM)
    if reason in ['orphaned_descendants','parent_lost']:return 1
    code=result['returnCode']
    return code if code>=0 else 128-code


def supervise(argv,record,*,timeout,grace=5,cancel=None):
    """Internal runner; CLI below exposes only fixed, owned-local jobs."""
    record=Path(record);record.parent.mkdir(parents=True,exist_ok=True)
    started=time.monotonic();events=[];signals={signal.SIGTERM,signal.SIGINT}
    old=signal.pthread_sigmask(signal.SIG_BLOCK,signals)
    execution_id=uuid.uuid4().hex;parent=process_identity(os.getppid())
    ancestry=[];ancestor=parent
    for _ in range(4):
        ancestry.append(ancestor)
        if not ancestor.get('parentPid') or ancestor['pid']==1:break
        ancestor=process_identity(ancestor['parentPid'])
    state={'executionId':execution_id,'supervisor':process_identity(os.getpid()),'parentAtStart':parent,'ancestryAtStart':ancestry,'pid':os.getpid(),'startedAt':time.time(),'timeoutSeconds':timeout,'automaticRetry':False,'events':events}
    def save():
        for event in events:event.setdefault('executionId',execution_id)
        temporary=record.with_suffix(record.suffix+'.tmp')
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
        with os.fdopen(fd,'w') as stream:json.dump(state,stream,indent=2);stream.write('\n');stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,record)
    proc=None
    try:
        # Restore the original signal mask in a fixed Python trampoline before
        # exec: inherited blocked SIGTERM would defeat the child's cleanup.
        launcher="import os,signal,sys; signal.pthread_sigmask(signal.SIG_SETMASK,[]); os.execvpe(sys.argv[1],sys.argv[1:],os.environ)"
        proc=subprocess.Popen(['/usr/bin/python3','-c',launcher,*argv],stdin=subprocess.DEVNULL,start_new_session=True,env={**os.environ,'HEXB_HARNESS_EXECUTION_ID':execution_id})
        state['childPid']=proc.pid;state['childProcessGroup']=proc.pid;state['childAtStart']=process_identity(proc.pid);save()
        stopping=None;reason=None
        while True:
            info=signal.sigtimedwait(signals,.05)
            if info:
                if info.si_signo not in signals:
                    # A malformed siginfo result is not evidence of a signal or
                    # sender. Never terminate the child based on untrusted metadata.
                    events.append({'event':'invalid_signal_metadata','observedSigno':info.si_signo,'at':time.time(),'senderAttributed':False});save()
                else:
                    sender_valid=info.si_code in [0,-1,-6] and info.si_pid>0 and info.si_uid>=0
                    event={'event':'received_signal','signal':info.si_signo,'signalCode':info.si_code,'senderAttributed':sender_valid,'at':time.time()}
                    if sender_valid:event.update(senderPid=info.si_pid,senderUid=info.si_uid)
                    events.append(event);reason='external_signal';save()
            # WNOWAIT retains the owned session leader PID until group cleanup,
            # preventing reuse of that process-group identity during grace.
            finished=os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if finished and stopping is None and not reason:
                if not group_running(proc.pid):break
                reason='orphaned_descendants'
            if not reason:
                current_parent=process_identity(parent['pid'])
                if os.getppid()!=parent['pid'] or current_parent.get('startTicks')!=parent.get('startTicks') or current_parent.get('state') in ['Z','unavailable']:
                    events.append({'event':'parent_lost','parentAtObservation':current_parent,'newParentPid':os.getppid(),'at':time.time()});reason='parent_lost'
            if not reason and cancel and cancel.is_set():reason='operator_cancel'
            elif not reason and time.monotonic()-started>=timeout:reason='supervisor_timeout'
            if reason and stopping is None:
                events.append({'event':'forwarded_sigterm','reason':reason,'at':time.time()})
                try:os.killpg(proc.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                stopping=time.monotonic();save()
            if stopping is not None and time.monotonic()-stopping>=grace:
                events.append({'event':'owned_group_cleanup_sigkill','at':time.time()})
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                deadline=time.monotonic()+1
                while group_running(proc.pid) and time.monotonic()<deadline:time.sleep(.01)
                break
        state['groupCleanupComplete']=not group_running(proc.pid)
        code=proc.wait();state['parentAtFinish']=process_identity(os.getppid());state.update(signalSenderObserved=any(e['event']=='received_signal'and e.get('senderAttributed',True) for e in events),returnCode=code,exitSignal=-code if code<0 else None,reason=reason or ('completed' if code==0 else 'child_failure'),finishedAt=time.time(),durationSeconds=round(time.monotonic()-started,3));save()
        return state
    finally:
        if proc and proc.poll() is None:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            proc.wait()
        signal.pthread_sigmask(signal.SIG_SETMASK,old)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('job',choices=['local-acceptance','isolated-pipeline','delegated-acceptance','delegated-recovery','delegated-followup','website-acceptance','interactive-acceptance','interactive-recovery']);parser.add_argument('--record',type=Path,required=True);args=parser.parse_args()
    args.record=args.record.resolve()
    root=Path(__file__).resolve().parents[3]
    if args.job in ['delegated-acceptance','delegated-recovery','delegated-followup','website-acceptance','interactive-acceptance','interactive-recovery']:
        command=['/usr/bin/python3','-u',str(root/'deploy/hexbounty/scripts'/{'interactive-recovery':'accept_phase90_recovery.py','interactive-acceptance':'accept_phase90.py','website-acceptance':'accept_phase80.py','delegated-acceptance':'accept_phase70.py','delegated-recovery':'accept_phase70_recovery.py','delegated-followup':'accept_phase70_followup.py'}[args.job])]
    elif args.job=='local-acceptance':
        command=['/usr/bin/python3','-u',str(root/'deploy/hexbounty/scripts/accept_phase62.py')]
    else:
        os.chdir(root/'backend');os.environ['HEXB_TEST_LAB_PIPELINE']='1'
        command=['/usr/local/go/bin/go','test','-v','-count=1','-timeout=6m','-run','^TestLabRealLocalHereticEvidenceReportPipeline$','./pkg/server/services']
        import shutil
        command[0]=shutil.which('go') or command[0]
    result=supervise(command,args.record,timeout=600,grace=10)
    return exit_status(result)

if __name__=='__main__':raise SystemExit(main())
