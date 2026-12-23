"""Durable reconnaissance checkpoint bound to one operator scope and source receipts."""
import hashlib
import json
import time

import analysis

RECON_TOOLS = {'lab_subfinder', 'lab_dig', 'lab_whois', 'lab_cli'}


def digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def checkpoint(db, key, scope, create=False):
    required = scope.get('requireReconnaissanceReport') is True
    if not required:
        return {'required': False, 'status': 'not_required'}
    from lab import complete_evidence
    sources = []
    candidates = {}
    limitations = []
    for oid, raw, status, result_raw in db.execute(
        'SELECT id,body,status,result FROM operations WHERE key=? AND scope_id=? ORDER BY created,id',
        (key, scope['scopeId']),
    ):
        if json.loads(raw)['tool'] != 'lab_subfinder':
            continue
        if status in ['proposed', 'approved', 'running', 'needs_review', 'interrupted']:
            return {'required': True, 'status': 'pending', 'reason': 'Passive discovery is pending or needs review'}
        if status != 'complete':
            limitations.append({'operationId': oid, 'status': status})
            continue
        result = json.loads(result_raw or '{}')
        invocation = result.get('invocation', {})
        if (not complete_evidence(result) or result.get('exitCode') != 0
                or invocation.get('scopeId') != scope['scopeId'] or invocation.get('identityHash') != key
                or not result.get('evidenceId')):
            return {'required': True, 'status': 'invalid', 'reason': 'Passive evidence integrity or scope binding failed'}
        output = result.get('stdout', '')
        try:
            if not isinstance(output, str) or len(output) > 65536:
                raise ValueError('invalid output size')
            for line in output.splitlines():
                if not line.strip():continue
                item=json.loads(line)
                if (not isinstance(item,dict) or not isinstance(item.get('host'),str)
                        or item.get('source')!='crtsh' or item.get('input')!=scope.get('targetDomain')):
                    raise ValueError('invalid passive JSONL')
        except (ValueError, TypeError):
            return {'required': True, 'status': 'invalid', 'reason': 'Passive output is malformed'}
        sources.append({'operationId': oid, 'evidenceId': result['evidenceId'], 'evidenceChecksum': result['evidenceChecksum']})
        for item in analysis.observe('lab_subfinder', output, scope):
            candidate = candidates.setdefault(item['name'], {'name': item['name'], 'type': 'domain',
                'confidence': 'passive_candidate_only', 'activeScopeExpanded': False, 'evidenceIds': []})
            if result['evidenceId'] not in candidate['evidenceIds']:
                candidate['evidenceIds'].append(result['evidenceId'])
    if not sources:
        return {'required': True, 'status': 'pending', 'reason': 'A successful passive discovery receipt is required'}
    binding = {'scopeId': scope['scopeId'], 'sources': sources, 'limitations': limitations}
    source_hash = digest(binding)
    row = db.execute('SELECT body FROM reconnaissance_reports WHERE scope_id=? AND owner=?', (scope['scopeId'], key)).fetchone()
    if row:
        try:
            stored = json.loads(row[0])
            if not isinstance(stored,dict):raise ValueError('invalid report')
        except (ValueError,TypeError):
            return {'required': True, 'status': 'invalid', 'reason': 'Reconnaissance report is malformed'}
        if stored.get('sha256') != digest({k: v for k, v in stored.items() if k != 'sha256'}):
            return {'required': True, 'status': 'invalid', 'reason': 'Reconnaissance report integrity failed'}
        if stored.get('sourceHash') == source_hash:
            return {'required': True, 'status': 'ready', 'report': stored}
    if not create:
        return {'required': True, 'status': 'pending', 'reason': 'Reconnaissance report generation required'}
    report = {'schemaVersion': 1, **binding, 'sourceHash': source_hash, 'generatedAt': time.time(),
              'targetDomain': scope.get('targetDomain', ''), 'targetIp': scope['targetIp'],
              'candidates': [candidates[name] for name in sorted(candidates)], 'vulnerabilityAsserted': False}
    report['sha256'] = digest(report)
    db.execute('INSERT INTO reconnaissance_reports VALUES(?,?,?) ON CONFLICT(scope_id) DO UPDATE SET body=excluded.body',
               (scope['scopeId'], key, json.dumps(report)))
    return {'required': True, 'status': 'ready', 'report': report}
