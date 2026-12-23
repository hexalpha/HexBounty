#!/usr/bin/env python3
"""Bounded RSS sampling of the host service's descendant processes, no argv capture."""
import json,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];DEST=ROOT/'docs/master-completion-evidence';root=int(subprocess.check_output(['systemctl','--user','show','hexbounty-kali-host-agent','-p','MainPID','--value']));end=time.monotonic()+240;peak=0;samples=0
while time.monotonic()<end:
 tree={};rss={}
 for p in Path('/proc').iterdir():
  if not p.name.isdigit():continue
  try:
   values={line.split(':',1)[0]:line.split(':',1)[1].strip()for line in(p/'status').read_text().splitlines()if ':'in line};tree[int(p.name)]=int(values['PPid']);rss[int(p.name)]=int(values.get('VmRSS','0 kB').split()[0])
  except (OSError,ValueError,KeyError):pass
 owned={root}
 for _ in range(16):owned|={pid for pid,parent in tree.items()if parent in owned}
 peak=max(peak,sum(rss.get(pid,0)for pid in owned));samples+=1
 if (DEST/'owned-workflow.json').exists():break
 time.sleep(.5)
(DEST/'browser-rss.json').write_text(json.dumps({'scope':'host agent plus owned descendants during workflow','peakSummedRssKiB':peak,'samples':samples,'limitation':'Summed RSS includes shared pages and Python/CLI processes; not unique physical Chromium memory.'},indent=2)+'\n')
