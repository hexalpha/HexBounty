"""Read-only Linux process receipts. Never signal a PID based on stale identity."""
import os
from pathlib import Path


def receipt(pid):
    root=Path('/proc')/str(pid)
    fields=(root/'stat').read_text().rsplit(')',1)[1].split()
    return {'pid':pid,'startTicks':fields[19],'bootId':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'uid':root.stat().st_uid,'processGroup':int(fields[2])}


def inspect(saved):
    if not saved:return {'state':'unknown','reason':'Legacy claim has no process receipt; completion cannot be established.'}
    try:
        current=receipt(saved['pid'])
        if current!=saved:return {'state':'gone','reason':'Recorded process identity no longer exists; PID reuse does not identify the old command.'}
        fields=(Path('/proc')/str(saved['pid'])/'stat').read_text().rsplit(')',1)[1].split()
        return {'state':'gone' if fields[0]=='Z' else 'alive','reason':'Recorded process is a zombie.' if fields[0]=='Z' else 'Recorded process still exists; closure is blocked.'}
    except FileNotFoundError:return {'state':'gone','reason':'Recorded process no longer exists.'}
    except (OSError,KeyError,ValueError,IndexError,TypeError):return {'state':'unknown','reason':'Process identity could not be verified.'}
