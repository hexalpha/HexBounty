import { describe, it, expect } from 'vitest';
import { operationSummary, workProgress, type WorkOperation } from './work-progress';
const operation: WorkOperation={id:'owned',argv:['nmap'],tool:'lab_nmap',status:'running'};
describe('Work status reports actual state',()=>{
    it('keeps a running process visible even if an old plan says complete',()=>expect(workProgress('complete',[operation]).label).toBe('Running Nmap'));
    it('shows loss of connection instead of a false live spinner',()=>expect(workProgress('running',[operation],1000,14000)).toMatchObject({label:'Connection interrupted',working:false}));
    it('does not call a stopping process finished',()=>expect(workProgress('stopped',[operation]).label).toBe('Stopping active tools'));
    it('does not mistake a completed conversation gate for a running tool',()=>expect(workProgress('complete',[{...operation,status:'complete'}])).toMatchObject({label:'Finished',working:false}));
    it('distinguishes model planning, approval and queued work',()=>{
        expect(workProgress('planning',[]).label).toBe('Planning next step');
        expect(workProgress('awaiting_plan_approval',[]).working).toBe(false);
        expect(workProgress('complete',[{...operation,status:'proposed'}]).label).toBe('Waiting for the next tool');
    });
    it('summarizes retained observations without parsing raw model text',()=>{
        expect(operationSummary({...operation,status:'complete',result:{stdout:'Invented vulnerability',observations:[{kind:'open_service',port:443,protocol:'tcp',service:'https'}]}})).toEqual(['Port 443/tcp open · https']);
    });
    it('shows the exact TCP ports selected for the recorded scan', () => {
        expect(operationSummary({ ...operation, status: 'complete', argv: ['nmap', '-p', '80,443'] }))
            .toContain('TCP port scope: 80, 443');
    });
    it('distinguishes a completed HTTP tool from successful page access', () => {
        const result = { exitCode: 0, observations: [{ kind: 'http_response', status: 403, path: '/page' }] };
        expect(operationSummary({ ...operation, tool: 'lab_curl', status: 'complete', result }))
            .toContain('HTTP 403 · /page · request refused');
    });
    it('keeps passive coverage distinct from the number of ZAP indicators', () => {
        const result = { observations: [{ kind: 'zap_passive', alerts: [{}] }] };
        expect(operationSummary({ ...operation, tool: 'lab_zap', status: 'complete', result }))
            .toEqual(['Passive review of captured response headers only', 'ZAP passive analysis: 1 indicators to review']);
    });
});
