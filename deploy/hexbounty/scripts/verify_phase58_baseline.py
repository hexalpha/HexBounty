#!/usr/bin/env python3
"""Read-only verification of the private pre-change snapshot and original exports."""
import json
import sys
from pathlib import Path
import subprocess
from html.parser import HTMLParser
sys.path.insert(0,str(Path(__file__).resolve().parent))
from accept_phase58 import request,session,BASE

class Text(HTMLParser):
    def __init__(self):super().__init__();self.parts=[]
    def handle_data(self,data):self.parts.append(data)

def main():
    snapshot=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/baseline.json').read_text())
    query="select json_build_object('reports',(select json_agg(t order by id) from phase47.hex_workspace_reports t),'runs',(select json_agg(t order by id) from phase47.hex_workspace_runs t));"
    raw=subprocess.check_output(['docker','--context','rootless','exec','hexbounty-phase47-db','sh','-c','psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"','sh',query])
    current=json.loads(raw)
    for kind in ['reports','runs']:
        rows={r['id']:r for r in current[kind]}
        assert all(rows.get(old['id'])==old for old in snapshot[kind]),kind+' original record changed'
    protected=Path.home()/'.local/share/hexbounty/phase47/secrets.env.disabled'
    vals=dict(line.split('=',1) for line in protected.read_text().splitlines() if '=' in line and not line.startswith('#'))
    admin=session();assert request(admin,'/api/v1/auth/login',{'mail':'admin@hexbounty.invalid','password':vals['OPERATOR_PASSWORD'].strip().strip('"').strip("'")})[0]==200
    dev=session();assert request(dev,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
    passed=0
    for old in snapshot['reports']:
        path='/api/v1/hex/workspace/reports/'+old['id']
        status,_,raw=request(admin,path);assert status==200
        report=json.loads(raw)['data']
        for fmt,ct in [('json','application/json'),('markdown','text/markdown; charset=utf-8'),('html','text/html; charset=utf-8')]:
            status,actual,raw=request(admin,path+'/export/'+fmt);body=raw.decode();assert status==200 and actual==ct
            if fmt=='json':assert json.loads(body)==report
            else:
                if fmt=='html':
                    parser=Text();parser.feed(body);body=''.join(parser.parts)
                assert all(report[f] in body for f in ['title','reproductionSummary','remediation'])
                assert all(e in body for e in report['evidence'])
            assert request(dev,path+'/export/'+fmt)[0]==404
            passed+=1
    print(json.dumps({'originalReportsUnchanged':len(snapshot['reports']),'originalRunsUnchanged':len(snapshot['runs']),'historicalExportsPassed':passed,'nonAdminDenials':passed,'currentTotals':{k:len(v) for k,v in current.items()}}))

if __name__=='__main__':main()
