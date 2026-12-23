export type WorkOperation = {
    argv: string[];
    id: string;
    tool: string;
    status: string;
    processReceipt?: { pid: number };
    result?: {
        durationMs?: number;
        exitCode?: number;
        stdout?: string;
        stderr?: string;
        evidenceId?: string;
        workerUid?: number;
        brokerUid?: number;
        effectiveUid?: number;
        dedicatedWorker?: { stdout?: string };
        observations?: Array<Record<string, unknown>>;
    };
};
export const toolName = (tool: string) => ({ lab_nmap: 'Nmap', lab_naabu: 'Naabu', lab_zap: 'OWASP ZAP', lab_httpx: 'HTTPx', lab_ffuf: 'FFUF', lab_feroxbuster: 'Feroxbuster', lab_whatweb: 'WhatWeb', lab_curl: 'HTTP checks', lab_openssl: 'TLS checks', lab_nuclei: 'Nuclei', lab_web: 'Website inspection', lab_browser: 'Browser', lab_cli: 'Worker check', lab_subfinder: 'Subfinder' }[tool] || tool.replace(/^lab_/, ''));

export function workProgress(status: string, operations: WorkOperation[], lastSync?: number, now=Date.now()) {
    const active=operations.filter((op)=>op.status==='running');
    const completed=operations.filter((op)=>op.status==='complete').length;
    const failed=operations.filter((op)=>['failed','blocked','interrupted','needs_review','timeout'].includes(op.status)).length;
    if(lastSync && now-lastSync>12000)return {label:'Connection interrupted',detail:'Showing the last confirmed state. Reconnecting…',working:false,tone:'warning'};
    if(['paused','stopped','cancelled'].includes(status) && active.length)return {label:status==='paused'?'Pausing after active tools':'Stopping active tools',detail:`${active.length} process still running · waiting for its final receipt`,working:true,tone:'warning'};
    if(['paused','stopped','cancelled'].includes(status))return {label:status==='paused'?'Paused':'Stopped',detail:`${completed} checks completed.`,working:false,tone:'quiet'};
    if(active.length)return {label:`Running ${active.map((op)=>toolName(op.tool)).join(' + ')}`,detail:`${completed} completed · ${active.length} running`,working:true,tone:'active'};
    if(status==='planning')return {label:'Planning next step',detail:`${completed} checks completed · choosing the next authorized tool`,working:true,tone:'active'};
    if(status==='awaiting_plan_approval'||status==='awaiting-approval')return {label:'Waiting for your approval',detail:'Review the permission request to continue.',working:false,tone:'warning'};
    if(['failed','blocked','Coverage incomplete','Checks need review'].includes(status))return {label:status==='Coverage incomplete'?'Assessment incomplete':'Needs attention',detail:`${completed} completed${failed?` · ${failed} checks need review`:''}. Open Details for the recorded reason.`,working:false,tone:'warning'};
    if(operations.some((op)=>['proposed','approved'].includes(op.status)))return {label:'Waiting for the next tool',detail:`${completed} completed · queued tools have not started`,working:false,tone:'quiet'};
    if(status==='ready')return {label:'Ready',detail:`${completed} completed · no tools running`,working:false,tone:'quiet'};
    if(status==='complete')return {label:failed?'Finished with issues':'Finished',detail:`${completed} checks completed${failed?` · ${failed} unsuccessful`:''} · no tools running`,working:false,tone:failed?'warning':'success'};
    return {label:status==='Connecting'?'Connecting…':'Preparing next step',detail:operations.length?`${completed} checks completed · no tool running yet`:'No tool has started yet.',working:status!=='Connecting',tone:'active'};
}

export function operationSummary(op: WorkOperation): string[] {
    if(op.status==='running')return ['Process is running. Results will appear when the tool returns.'];
    if(['proposed','approved'].includes(op.status))return [op.status==='approved'?'Approved · waiting to start':'Queued · not started'];
    if(op.status!=='complete')return [`Check ${op.status.replaceAll('_',' ')}${op.result?.exitCode!==undefined?` (exit ${op.result.exitCode})`:''}. The recorded output is available below.`];
    const lines: string[]=[];
    const coverage: string[] = [];
    if (['lab_nmap', 'lab_naabu'].includes(op.tool)) {
        const portListIndex = op.argv.indexOf('-p');
        const ports = portListIndex >= 0 ? op.argv[portListIndex + 1] : undefined;
        if (ports && /^\d+(,\d+)*$/.test(ports)) {
            coverage.push(`TCP port scope: ${ports.split(',').join(', ')}`);
        }
    }
    if (op.tool === 'lab_zap') coverage.push('Passive review of captured response headers only');
    for(const item of op.result?.observations || []) {
        if(item.kind==='open_service')lines.push(`Port ${item.port}/${item.protocol || 'tcp'} open${item.service && item.service!=='unknown'?` · ${item.service}`:''}`);
        if (['http_response', 'web_http'].includes(String(item.kind))) {
            const path = item.path ? ` · ${item.path}` : '';
            const outcome = item.status === 403 ? ' · request refused' : '';
            lines.push(`HTTP ${item.status}${path}${outcome}`);
        }
        if(item.kind==='tls_negotiation')lines.push(`${item.protocol} · ${item.cipher}`);
        if(item.kind==='tls_certificate')lines.push(item.trustVerified?'Certificate trust verified':'Certificate trust needs review');
        if(item.kind==='technology')lines.push(`${item.name}: ${item.value}`);
        if(item.kind==='web_finding' && item.webFinding && typeof item.webFinding==='object') {
            const finding=item.webFinding as Record<string,unknown>;
            if(typeof finding.title==='string')lines.push(`${finding.title} · needs validation`);
        }
        if(item.kind==='zap_passive' && Array.isArray(item.alerts))lines.push(`ZAP passive analysis: ${item.alerts.length} indicators to review`);
    }
    const observations = [...new Set(lines)].slice(0, 3);
    return [...coverage, ...(observations.length ? observations : ['Check completed. No structured observations recorded.'])];
}
