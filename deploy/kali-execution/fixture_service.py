"""Acceptance-owned loopback HTTP fixture; no external requests, 30-minute cap."""
import json,signal,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from web_fixture import WebsiteFixture
P=Path.home()/'.local/share/hexbounty/kali-execution/fixture';P.mkdir(mode=0o700,parents=True,exist_ok=True);fixture=WebsiteFixture(str(P));(P/'state.json').write_text(json.dumps({'url':fixture.url,'port':fixture.server.server_port,'started':time.time()}));running=True

def stop(*_):
 global running
 running=False
signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
try:
 until=time.monotonic()+1800
 while running and time.monotonic()<until:(P/'requests.json').write_text(json.dumps(fixture.server.requests));time.sleep(.5)
finally:fixture.close();(P/'requests.json').write_text(json.dumps(fixture.server.requests))
