import { ArrowRight, Globe, LoaderCircle, Shield, SlidersHorizontal } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';

import type { ApiRun } from '@/pages/hexbounty/hexbounty-api';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';

import { api, refreshHistory } from './api';

const parseAssetList = (value: string) => [
    ...new Set(
        value
            .split(/[\n,]/)
            .map((item) => item.trim())
            .filter(Boolean),
    ),
];

const validScopePath = (value: string) => {
    const path = value.trim();

    return (
        path.startsWith('/') &&
        !path.startsWith('//') &&
        !/[?#\\\s]/.test(path) &&
        !path.split('/').some((part) => part === '.' || part === '..') &&
        path.length <= 200
    );
};

const scopePathContains = (path: string, allowed: string) =>
    path === allowed || (allowed !== '/' && allowed.endsWith('/') && path.startsWith(allowed));

function workTargetUrl(value: string) {
    const input = value.trim();
    const hasScheme = input.includes('://');
    const url = new URL(hasScheme ? input : 'https://' + input);
    url.hostname = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!hasScheme && (/^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname) || ['localhost','localhost.localdomain'].includes(url.hostname))) {
        url.protocol = 'http:';
    }
    if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
    return url;
}

function initialPath(target: string) {
    try { return target ? workTargetUrl(target).pathname || '/' : ''; }
    catch { return ''; }
}

const expirationForMinutes = (minutes: number) => Date.now() / 1000 + minutes * 60;

export default function WorkPage() {
    const navigate = useNavigate();
    const [params] = useSearchParams();
    const initialTarget = params.get('target') || '';
    const initialMode = params.get('mode');
    const [target, setTarget] = useState(initialTarget);
    const [objective, setObjective] = useState('');
    const [allowedAssetsText, setAllowedAssetsText] = useState(targetHost(initialTarget));
    const [excludedAssetsText, setExcludedAssetsText] = useState('');
    const [pathScopeText, setPathScopeText] = useState(initialPath(initialTarget));
    const [rulesOfEngagement, setRulesOfEngagement] = useState('');
    const [scopeEdited, setScopeEdited] = useState(false);
    const [pathScopeEdited, setPathScopeEdited] = useState(false);
    const [type, setType] = useState('OWNED_APPLICATION');
    const [mode, setMode] = useState(initialMode && ['MANUAL','ASSISTED','AUTOMATIC'].includes(initialMode) ? initialMode : 'AUTOMATIC');
    const [intensity, setIntensity] = useState('HIGH');
    const [authorized, setAuthorized] = useState(false);
    const [isolated, setIsolated] = useState(false);
    const [browser, setBrowser] = useState(true);
    const [privileged, setPrivileged] = useState(false);
    const [profile, setProfile] = useState('');
    const [kaliTools, setKaliTools] = useState(true);
    const [availableAdapters, setAvailableAdapters] = useState<string[]>([]);
    const [profiles, setProfiles] = useState<string[]>([]);
    const [ca, setCa] = useState('');
    const [minutes, setMinutes] = useState(30);
    const [reference, setReference] = useState('');
    const [operations, setOperations] = useState(12);
    const [maxPages, setMaxPages] = useState(2);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [challenge, setChallenge] = useState('parameter-role-v1');
    const [runs, setRuns] = useState<ApiRun[]>([]);
    const [existing, setExisting] = useState('');
    const [key] = useState(() => crypto.randomUUID());
    const allowedAssets = parseAssetList(allowedAssetsText);
    const excludedAssets = parseAssetList(excludedAssetsText);
    const pathScope = parseAssetList(pathScopeText);
    const primaryHost = targetHost(target);
    const scopeValid = Boolean(
        primaryHost &&
        allowedAssets.length > 0 &&
        allowedAssets.every(validScopeAsset) &&
        excludedAssets.every(validScopeAsset) &&
        pathScope.length > 0 &&
        pathScope.every(validScopePath) &&
        pathScope.some((path) =>
            scopePathContains(workTargetUrl(target).pathname || '/', path),
        ) &&
        allowedAssets.some((asset) => scopeAssetContains(primaryHost, asset)) &&
        !excludedAssets.some((asset) => scopeAssetContains(primaryHost, asset)),
    );
    const entry = primaryHost ? workTargetUrl(target) : undefined;
    const rootHttp = entry?.protocol === 'http:' && entry.pathname === '/' && pathScope.includes('/');
    const expandedMethods = kaliTools ? [
        ...availableAdapters.filter((name) => ['lab_zap', 'lab_nmap', 'lab_naabu'].includes(name) ||
            (entry?.protocol === 'http:' && (name === 'lab_ffuf' || name === 'lab_feroxbuster' && pathScope.includes('/') && pathScope.some((path) => path !== '/'))) || (rootHttp && ['lab_httpx', 'lab_whatweb'].includes(name))),
        ...(entry?.protocol === 'https:' ? ['lab_openssl'] : []),
        ...(rootHttp && availableAdapters.includes('lab_nuclei') ? ['lab_nuclei'] : []),
    ] : [];
    const selectedMethods = [...new Set([
        'lab_web',
        ...(privileged ? ['lab_privileged'] : []),
        ...(profile ? ['lab_cli'] : []),
        ...(browser ? ['lab_browser'] : []),
        ...(intensity === 'HIGH' ? ['lab_curl'] : []),
        ...(intensity === 'AGGRESSIVE' ? ['lab_train'] : []),
        ...expandedMethods,
    ])];
    const methodLabels: Record<string, string> = {
        lab_browser: 'scoped browser snapshot',
        lab_zap: 'ZAP passive response analysis',
        lab_cli: 'reviewed local metadata profile',
        lab_curl: 'bounded HTTP/TLS checks',
        lab_privileged: 'separate one-use loopback capability',
        lab_train: 'owned local training validation',
        lab_web: 'bounded HTTP metadata and indicators',
        lab_ffuf: 'FFUF approved-path discovery',
        lab_feroxbuster: 'Feroxbuster approved-path discovery',
        lab_nmap: 'Nmap TCP service checks',
        lab_naabu: 'Naabu TCP connect discovery',
        lab_openssl: 'TLS certificate checks',
        lab_httpx: 'HTTPx metadata',
        lab_whatweb: 'WhatWeb server fingerprinting',
        lab_nuclei: 'reviewed Nuclei informational template',
    };
    useEffect(() => {
        void api<{ reviewedProfiles: string[]; reconnaissanceRegistry?: Array<{toolId: string | null; name?: string; installed?: boolean; availability: string}> }>('/kali/capabilities?limit=1')
            .then((r) => {
                setProfiles(r.reviewedProfiles || []);
                const registry = r.reconnaissanceRegistry || [];
                const reviewed = registry.filter((tool) => tool.toolId && tool.availability === 'available').map((tool) => tool.toolId!);
                if (registry.some((tool) => tool.name === 'nuclei' && tool.installed)) reviewed.push('lab_nuclei');
                setAvailableAdapters(reviewed);
                setAuthorized(false);
            })
            .catch(() => undefined);
        void api<{ runs: ApiRun[] }>('/runs')
            .then((r) => setRuns(r.runs))
            .catch(() => undefined);
    }, []);

    const taskObjectiveText = objective.trim() || 'Assess the authorized website, collect evidence, explain verified observations and recommend remediation.';

    const submit = async () => {
        setError('');

        if (type === 'EXISTING') {
            if (existing) {
                navigate(`/work/${existing}`);
            } else {
                setError('Select an existing assessment.');
            }

            return;
        }

        if (!authorized) {
            setError('Confirm the required authorization statement for this exact scope.');

            return;
        }

        let runId = '';
        setBusy(true);

        try {
            const url = workTargetUrl(target);

            if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) {
                throw Error('Use an HTTP(S) URL, IP or domain without embedded credentials or fragments.');
            }

            const requestedAssets = parseAssetList(allowedAssetsText);
            const requestedExclusions = parseAssetList(excludedAssetsText);

            if (
                !requestedAssets.length ||
                !requestedAssets.every(validScopeAsset) ||
                !requestedExclusions.every(validScopeAsset) ||
                !pathScope.length ||
                !pathScope.every(validScopePath)
            ) {
                throw Error(
                    'Use hostnames, leading *.domain wildcards, IPv4 addresses, or IPv4 CIDR ranges for assets, and exact URL paths or explicit directory paths for web scope.',
                );
            }

            if (!requestedAssets.some((asset) => scopeAssetContains(url.hostname.toLowerCase(), asset))) {
                throw Error('The primary target must be covered by an operator-entered in-scope asset.');
            }

            if (requestedExclusions.some((asset) => scopeAssetContains(url.hostname.toLowerCase(), asset))) {
                throw Error('The primary target is covered by an excluded asset.');
            }

            if (!pathScope.some((path) => scopePathContains(url.pathname || '/', path))) {
                throw Error('The target URL path must be included in operator-defined path scope.');
            }

            if (objective.trim().length + rulesOfEngagement.trim().length > 1800) {
                throw Error('Objective and rules of engagement must fit within 1,800 characters.');
            }

            if (
                intensity === 'AGGRESSIVE' &&
                (!isolated || !/^127\./.test(url.hostname) || !['CTF', 'LAB'].includes(type))
            ) {
                throw Error(
                    'Aggressive verification is restricted to an explicitly confirmed isolated loopback lab or CTF.',
                );
            }

            if (
                privileged &&
                (intensity !== 'HIGH' || !['CTF', 'LAB'].includes(type) || url.hostname !== '127.0.0.1')
            ) {
                throw Error(
                    'The reviewed privileged diagnostic requires High intensity and an owned 127.0.0.1 lab or CTF.',
                );
            }

            if (type === 'BUG_BOUNTY' && !reference.trim()) {
                throw Error(
                    'Record the applicable program authorization and scope reference in Permissions before starting.',
                );
            }

            const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
            const toolPresets: Record<string, Record<string, unknown>> = {
                lab_cli: { profileId: profile },
                lab_curl: { path: url.pathname || '/', port, scheme: url.protocol.slice(0, -1) },
                lab_nmap: { ports: [port] },
                lab_naabu: { ports: [port] },
                lab_openssl: { port },
                lab_httpx: { port, scheme: 'http' },
                lab_ffuf: { port, scheme: 'http' },
                lab_feroxbuster: { port, scheme: 'http' },
                lab_whatweb: { port },
                lab_nuclei: { port, scheme: 'http', templateId: 'http-observation-v1' },
            };
            const local = /^127\./.test(url.hostname) || url.hostname === 'localhost.localdomain';
            const literal = /^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname);
            const taskObjective = [
                taskObjectiveText,
                rulesOfEngagement.trim()
                    ? 'Operator-provided rules of engagement (do not expand scope):\n' + rulesOfEngagement.trim()
                    : '',
            ]
                .filter(Boolean)
                .join('\n\n');
            const run = await api<ApiRun>('/runs', {
                body: JSON.stringify({
                    allowedAssets: requestedAssets,
                    authorizationConfirmed: true,
                    autonomyMode:
                        mode === 'AUTOMATIC' ? 'FULLY_AUTOMATIC' : mode === 'MANUAL' ? 'MANUAL' : 'SEMI_AUTOMATIC',
                    excludedAssets: requestedExclusions,
                    mode: 'read-only',
                    notes: taskObjective,
                    program: objective.trim().slice(0, 100) || `Assess ${url.hostname}`,
                    target: url.hostname,
                    work: {
                        intensity,
                        isolatedLab: isolated,
                        objective: taskObjective,
                        targetType: type,
                    },
                }),
                headers: { 'Idempotency-Key': 'chat-work-' + key },
                method: 'POST',
            });
            runId = run.id;
            refreshHistory();
            const maxRequests = intensity === 'NORMAL' ? 12 : intensity === 'HIGH' ? 30 : 40;
            await api(`/runs/${run.id}/work/scope`, {
                body: JSON.stringify({
                    executionMode: mode === 'AUTOMATIC' ? 'AUTONOMOUS' : mode,
                    expiresAt: expirationForMinutes(minutes),
                    initialAuthorization: true,
                    maxOperations: operations,
                    methods: selectedMethods,
                    paths: pathScope,
                    permissionReference: reference || 'operator:exact-task-authorization',
                    platform: local
                        ? 'LOCAL_LAB'
                        : type === 'BUG_BOUNTY'
                          ? 'AUTHORIZED_BUG_BOUNTY'
                          : ['CTF', 'LAB'].includes(type)
                            ? 'OWNED_REMOTE_LAB'
                            : 'PRIVATE_ASSESSMENT',
                    ports: [port],
                    targetDomain: literal ? '' : url.hostname,
                    targetIp: literal ? url.hostname : '',
                    tlsCaPem: ca,
                    toolDefaults: Object.fromEntries(selectedMethods.map((method) => [method, toolPresets[method] || {}])),
                    webConfig: {
                        captureScreenshot: browser,
                        challengeId: intensity === 'AGGRESSIVE' ? challenge : '',
                        maxPages: Math.min(maxPages, intensity === 'NORMAL' ? 2 : 5),
                        maxRequests,
                        objective: taskObjective,
                        pathPrefixes: pathScope,
                        url: url.href,
                        workflow: intensity === 'AGGRESSIVE' ? 'TRAINING' : 'ASSESSMENT',
                        ...(browser
                            ? {
                                  browser: {
                                      actions: [
                                          {
                                              id: 'owned-page',
                                              type: 'navigate',
                                              url: url.href,
                                          },
                                          {
                                              id: 'owned-snapshot',
                                              type: 'snapshot',
                                          },
                                      ],
                                      aiActions: false,
                                      enabled: true,
                                      maxActions: 2,
                                  },
                              }
                            : {}),
                    },
                }),
                method: 'POST',
            });

            {
                await api(`/runs/${run.id}/work/agent`, {
                    body: JSON.stringify({ action: privileged ? 'prepare' : 'start', nonce: key }),
                    method: 'POST',
                });
            }

            navigate(`/work/${run.id}`);
        } catch (reason) {
            const message = reason instanceof Error ? reason.message : 'Work setup failed';

            if (runId) {
                navigate(`/work/${runId}`, { state: { setupError: message } });
            } else {
                setError(message);
            }
        } finally {
            setBusy(false);
        }
    };

    return (
        <div
            className="flex-1 overflow-y-auto px-4 pb-12 sm:px-8"
            data-testid="work-mode"
        >
            <div className="mx-auto max-w-3xl pt-12 sm:pt-20">
                <div className="mb-9 text-center">
                    <div className="mb-4 flex items-center justify-center gap-2 text-xs tracking-widest text-red-300">
                        <Shield className="size-4" /> HEXBOUNTY WORK
                    </div>
                    <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
                        What should HexBounty work on?
                    </h1>
                    <p className="mt-4 text-sm leading-6 text-slate-400">
                        Enter your website, choose a mode and authorize the assessment. Follow progress and results in chat.
                    </p>
                </div>
                <form
                    className="hex-work-card space-y-5 p-5 sm:p-7"
                    onSubmit={(e) => {
                        e.preventDefault();
                        void submit();
                    }}
                >
                    <label className="block space-y-2 text-xs text-slate-400">
                        Target domain / IP / URL / owned lab
                        <Input
                            aria-label="Work target"
                            className="border-white/10 bg-black/20"
                            maxLength={500}
                            onChange={(e) => {
                                const value = e.target.value;
                                setAuthorized(false);
                                setTarget(value);
                                const host = targetHost(value);

                                if (!scopeEdited && host) {
                                    setAllowedAssetsText(host);
                                }

                                if (!pathScopeEdited) {
                                    try {
                                        setPathScopeText(
                                            workTargetUrl(value).pathname || '/',
                                        );
                                    } catch {
                                        setPathScopeText('');
                                    }
                                }
                            }}
                            placeholder="https://your-website.com"
                            required={type !== 'EXISTING'}
                            value={target}
                        />
                    </label>
                            <fieldset>
                                <legend>Execution mode</legend>
                                <div className="mt-2 flex flex-wrap gap-3">
                                    {[
                                        ['AUTOMATIC', 'Fully auto'],
                                        ['ASSISTED', 'Semi-auto'],
                                        ['MANUAL', 'Manual'],
                                    ].map(([v, l]) => (
                                        <label key={v}>
                                            <input
                                                checked={mode === v}
                                                className="mr-1 accent-red-500"
                                                name="execution"
                                                onChange={() => {
                                                    setAuthorized(false);
                                                    setMode(v!);
                                                }}
                                                type="radio"
                                                value={v}
                                            />
                                            {l}
                                        </label>
                                    ))}
                                </div>
                            </fieldset>

                    {kaliTools && <p className="text-xs text-slate-400">Authorized tools · {selectedMethods.map((method) => methodLabels[method]).join(' · ')}</p>}
                    <p className="text-xs text-slate-400" role="status">
                        {mode === 'MANUAL' ? 'The model plans the task. You approve and launch each action.' : mode === 'ASSISTED' ? 'The model prepares a plan and waits for your approval before execution.' : 'The model plans and executes within your authorized scope, then reports in chat.'}
                    </p>
                    <p className="text-xs text-slate-400">
                        {primaryHost || 'Enter your website'} · {pathScope.join(', ') || '/'} · {minutes} minutes
                    </p>
                    <details className="hex-work-expert text-xs text-slate-400">
                        <summary className="flex cursor-pointer items-center gap-2 py-2">
                            <SlidersHorizontal className="size-3.5" /> Permissions & advanced settings
                        </summary>
                    <section
                        aria-label="Operator-defined scope"
                        className="grid gap-4 rounded-xl border border-white/10 bg-black/15 p-4 sm:grid-cols-2"
                    >
                        <label className="block space-y-2 text-xs text-slate-400">
                            In-scope assets
                            <Textarea
                                aria-label="In-scope assets"
                                className="min-h-20 resize-y border-white/10 bg-black/20"
                                maxLength={4096}
                                onChange={(e) => {
                                    setAuthorized(false);
                                    setScopeEdited(true);
                                    setAllowedAssetsText(e.target.value);
                                }}
                                placeholder="app.example.test\n*.approved.example.test\n192.0.2.16/28"
                                value={allowedAssetsText}
                            />
                        </label>
                        <label className="block space-y-2 text-xs text-slate-400">
                            Explicit exclusions
                            <Textarea
                                aria-label="Excluded assets"
                                className="min-h-20 resize-y border-white/10 bg-black/20"
                                maxLength={4096}
                                onChange={(e) => {
                                    setAuthorized(false);
                                    setExcludedAssetsText(e.target.value);
                                }}
                                placeholder="vendor.example.test\n192.0.2.18"
                                value={excludedAssetsText}
                            />
                        </label>
                        <label className="block space-y-2 text-xs text-slate-400 sm:col-span-2">
                            In-scope web paths
                            <Textarea
                                aria-label="In-scope web paths"
                                className="min-h-16 resize-y border-white/10 bg-black/20"
                                maxLength={2048}
                                onChange={(e) => {
                                    setAuthorized(false);
                                    setPathScopeEdited(true);
                                    setPathScopeText(e.target.value);
                                }}
                                placeholder="/account\n/api/public/"
                                value={pathScopeText}
                            />
                        </label>
                        <p className="text-[11px] leading-5 text-slate-500 sm:col-span-2">
                            Enter one hostname, leading <code>*.domain</code> wildcard, IPv4 address, or IPv4 CIDR per
                            line. A bare hostname is exact; wildcard subdomains must be explicit. Discovered hosts are
                            inventory only. Active execution remains pinned to the primary target. Web paths are exact;
                            append <code>/</code> to a non-root path to authorize its descendants.
                        </p>
                    </section>
                    <label className="block space-y-2 text-xs text-slate-400">
                        Additional instructions (optional)
                        <Textarea
                            aria-label="Work objective"
                            className="min-h-32 resize-y border-white/10 bg-black/20 text-sm"
                            maxLength={1200}
                            onChange={(e) => {
                                setAuthorized(false);
                                setObjective(e.target.value);
                            }}
                            placeholder="Enter the assessment objective and the work HexBounty should perform…"
                            value={objective}
                        />
                    </label>
                    <div className="rounded-xl border border-white/5 bg-black/15 p-4 text-xs leading-6 text-slate-400">
                        <p className="font-medium text-slate-200">Authorization summary</p>
                        <p>Primary target: {primaryHost || 'Enter a valid HTTP(S) target above.'}</p>
                        <p>In scope: {allowedAssets.join(', ') || 'None entered'}</p>
                        <p>Excluded: {excludedAssets.join(', ') || 'None entered'}</p>
                        <p>Web paths: {pathScope.join(', ') || 'None entered'}</p>
                        <p>Permitted methods: {selectedMethods.map((method) => methodLabels[method]).join(' · ')}</p>
                        <p>
                            Limits: {minutes} minutes · {operations} operations ·{' '}
                            {intensity === 'NORMAL' ? 12 : intensity === 'HIGH' ? 30 : 40} requests · up to{' '}
                            {Math.min(maxPages, intensity === 'NORMAL' ? 2 : 5)} pages.
                        </p>
                        <label className="mt-2 flex items-center gap-2">
                            Maximum pages
                            <select
                                aria-label="Maximum pages"
                                className="hex-select"
                                onChange={(e) => {
                                    setAuthorized(false);
                                    setMaxPages(Number(e.target.value));
                                }}
                                value={Math.min(maxPages, intensity === 'NORMAL' ? 2 : 5)}
                            >
                                {Array.from({ length: intensity === 'NORMAL' ? 2 : 5 }, (_, index) => index + 1).map(
                                    (pages) => (
                                        <option
                                            key={pages}
                                            value={pages}
                                        >
                                            {pages}
                                        </option>
                                    ),
                                )}
                            </select>
                        </label>
                        {!scopeValid && primaryHost && (
                            <p
                                className="text-amber-300"
                                role="status"
                            >
                                The primary target must be covered by a valid in-scope entry and not match an exclusion.
                            </p>
                        )}
                    </div>
                        <div className="mt-4 grid gap-4 rounded-xl border border-white/5 bg-black/15 p-4 sm:grid-cols-2">
                            <label>
                                Target type
                                <select
                                    aria-label="Target type"
                                    className="hex-select mt-2 w-full"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setType(e.target.value);
                                    }}
                                    value={type}
                                >
                                    {[
                                        ['OWNED_APPLICATION', 'Owned application'],
                                        ['AUTHORIZED_WEBSITE', 'Authorized website'],
                                        ['LAB', 'Owned local lab'],
                                        ['CTF', 'Operator-controlled CTF'],
                                        ['BUG_BOUNTY', 'Authorized bug bounty'],
                                        ['EXISTING', 'Existing assessment'],
                                    ].map(([v, l]) => (
                                        <option
                                            key={v}
                                            value={v}
                                        >
                                            {l}
                                        </option>
                                    ))}
                                </select>
                            </label>
                            {type === 'EXISTING' && (
                                <label>
                                    Previous task
                                    <select
                                        aria-label="Existing assessment"
                                        className="hex-select mt-2 w-full"
                                        onChange={(e) => setExisting(e.target.value)}
                                        value={existing}
                                    >
                                        <option value="">Select saved work</option>
                                        {runs.map((r) => (
                                            <option
                                                key={r.id}
                                                value={r.id}
                                            >
                                                {r.program}
                                            </option>
                                        ))}
                                    </select>
                                </label>
                            )}
                    <label className="flex items-center gap-2 text-sm">
                        <input type="checkbox" aria-label="Kali assessment tools" checked={kaliTools} onChange={(e) => {
                            setAuthorized(false);
                            setKaliTools(e.target.checked);
                            if (e.target.checked) { setIntensity('HIGH'); setOperations(12); }
                        }} />
                        Kali assessment tools
                    </label>
                            <label>
                                Testing intensity
                                <select
                                    aria-label="Testing intensity"
                                    className="hex-select mt-2 w-full"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setIntensity(e.target.value);
                                        if (e.target.value !== 'HIGH') setKaliTools(false);
                                    }}
                                    value={intensity}
                                >
                                    <option value="NORMAL">Normal · bounded HTTP inspection</option>
                                    <option value="HIGH">High · additional reviewed checks</option>
                                    <option value="AGGRESSIVE">Aggressive · isolated owned lab only</option>
                                </select>
                            </label>
                            <label>
                                Permission window
                                <select
                                    aria-label="Permission duration"
                                    className="hex-select mt-2 w-full"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setMinutes(Number(e.target.value));
                                    }}
                                    value={minutes}
                                >
                                    {[5, 15, 30, 60].map((n) => (
                                        <option
                                            key={n}
                                            value={n}
                                        >
                                            {n} minutes
                                        </option>
                                    ))}
                                </select>
                            </label>
                            <label>
                                Operation budget
                                <select
                                    aria-label="Operation budget"
                                    className="hex-select mt-2 w-full"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setOperations(Number(e.target.value));
                                    }}
                                    value={operations}
                                >
                                    {[3, 6, 8, 12].map((n) => (
                                        <option
                                            key={n}
                                            value={n}
                                        >
                                            {n} operations maximum
                                        </option>
                                    ))}
                                </select>
                            </label>
                            <label>
                                Authorization reference
                                <Input
                                    aria-label="Authorization reference"
                                    className="mt-2"
                                    maxLength={200}
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setReference(e.target.value);
                                    }}
                                    placeholder="Ownership / assignment / applicable program scope"
                                    value={reference}
                                />
                            </label>
                            <label className="sm:col-span-2">
                                Optional program policy / rules of engagement
                                <Textarea
                                    aria-label="Rules of engagement"
                                    className="mt-2 min-h-20"
                                    maxLength={1000}
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setRulesOfEngagement(e.target.value);
                                    }}
                                    placeholder="Add operator-provided testing restrictions or program rules. Scope boundaries above remain authoritative."
                                    value={rulesOfEngagement}
                                />
                            </label>
                            <div className="rounded-lg border border-white/5 p-3 leading-6">
                                <span className="text-slate-200">Standard system permissions</span>
                                <p>
                                    Reviewed non-root tools, protected UID996 metadata, and exact-origin browser
                                    inspection. Heretic has no operator-shell access.
                                </p>
                                <p>Model: configured local Heretic · bounded planning context.</p>
                            </div>
                            <label>
                                Protected AI worker profile
                                <select
                                    aria-label="Reviewed AI worker profile"
                                    className="hex-select mt-2 w-full"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setProfile(e.target.value);
                                    }}
                                    value={profile}
                                >
                                    <option value="">No local metadata operation</option>
                                    {[...new Set(['identity', ...profiles])].map((p) => (
                                        <option
                                            key={p}
                                            value={p}
                                        >
                                            {p}
                                        </option>
                                    ))}
                                </select>
                            </label>
                            <label className="flex items-start gap-2">
                                <input
                                    checked={browser}
                                    className="mt-1 accent-red-500"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setBrowser(e.target.checked);
                                    }}
                                    type="checkbox"
                                />
                                Allow isolated browser navigation and screenshot of this exact URL.
                            </label>
                            <label className="flex items-start gap-2 sm:col-span-2">
                                <input
                                    checked={privileged}
                                    className="mt-1 accent-red-500"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setPrivileged(e.target.checked);
                                    }}
                                    type="checkbox"
                                />
                                Include the separately approved privileged loopback diagnostic (High + owned 127.0.0.1
                                lab/CTF only). Planning waits for its one-use approval.
                            </label>
                            {intensity === 'AGGRESSIVE' && (
                                <div className="space-y-3 rounded-lg border border-amber-500/20 p-3 sm:col-span-2">
                                    <label className="flex gap-2">
                                        <input
                                            checked={isolated}
                                            onChange={(e) => {
                                                setAuthorized(false);
                                                setIsolated(e.target.checked);
                                            }}
                                            type="checkbox"
                                        />
                                        I control this isolated loopback lab and approve its reviewed challenge
                                        validation.
                                    </label>
                                    <select
                                        aria-label="Lab challenge"
                                        className="hex-select w-full"
                                        onChange={(e) => {
                                            setAuthorized(false);
                                            setChallenge(e.target.value);
                                        }}
                                        value={challenge}
                                    >
                                        <option value="parameter-role-v1">Owned role-parameter verification</option>
                                        <option value="juice-scoreboard-v1">Owned Juice Shop scoreboard</option>
                                    </select>
                                </div>
                            )}
                            <label className="sm:col-span-2">
                                Optional development CA (public PEM certificate)
                                <Textarea
                                    aria-label="Development CA certificate"
                                    className="mt-2 min-h-16"
                                    onChange={(e) => {
                                        setAuthorized(false);
                                        setCa(e.target.value);
                                    }}
                                    placeholder="Public certificate only; never a private key"
                                    value={ca}
                                />
                            </label>
                        </div>
                    </details>
                    <div className="rounded-xl border border-white/5 bg-black/15 p-4 text-xs leading-6 text-slate-400">
                        <p className="mb-2">
                            <Globe className="mr-2 inline size-3.5" />
                            The primary target uses its exact origin, port and path. Scope is fixed for this task.
                        </p>
                        <label className="flex items-start gap-3">
                            <input
                                aria-label="Authorization confirmation"
                                checked={authorized}
                                className="mt-1.5 accent-red-500"
                                onChange={(e) => setAuthorized(e.target.checked)}
                                type="checkbox"
                            />
                            I confirm that I own this target or have explicit authorization to test the complete scope
                            defined above.
                        </label>
                    </div>
                    {error && (
                        <p
                            className="text-sm text-red-300"
                            role="alert"
                        >
                            {error}
                        </p>
                    )}
                    <div className="flex items-center justify-between gap-4 border-t border-white/5 pt-5">
                        <span className="text-[11px] text-slate-500">Your task and evidence stay in your account.</span>
                        <Button
                            className="gap-2"
                            disabled={
                                busy ||
                                (type === 'EXISTING' ? !existing : !authorized || !scopeValid)
                            }
                            type="submit"
                        >
                            {busy ? (
                                <LoaderCircle className="size-4 animate-spin" />
                            ) : (
                                <ArrowRight className="size-4" />
                            )}
                            {busy ? 'Preparing task…' : type === 'EXISTING' ? 'Open Work' : 'Start Task'}
                        </Button>
                    </div>
                </form>
                <p className="mt-5 text-center text-xs text-slate-500">
                    Chat stays independent.{' '}
                    <Link
                        className="text-slate-300 hover:text-red-300"
                        to="/chat"
                    >
                        Open Chat
                    </Link>
                </p>
            </div>
        </div>
    );
}

function ipv4Number(value: string): bigint | undefined {
    const parts = value.split('.');

    if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) {
        return undefined;
    }

    return parts.reduce((number, part) => (number << 8n) | BigInt(Number(part)), 0n);
}

function scopeAssetContains(host: string, asset: string) {
    const value = asset.trim().toLowerCase();
    const [network, prefixText] = value.split('/');

    if (prefixText !== undefined) {
        const target = ipv4Number(host);
        const base = ipv4Number(network ?? '');
        const prefix = Number(prefixText);

        if (target === undefined || base === undefined || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
            return false;
        }

        const mask = prefix === 0 ? 0n : (0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn;

        return (target & mask) === (base & mask);
    }

    if (value.startsWith('*.')) {
        return host !== value.slice(2) && host.endsWith('.' + value.slice(2));
    }

    return host === value;
}

function targetHost(value: string) {
    try {
        const url = workTargetUrl(value);
        const host = url.hostname.toLowerCase();

        if (
            !['http:', 'https:'].includes(url.protocol) ||
            url.username ||
            url.password ||
            url.hash ||
            url.search ||
            host.includes(':') ||
            !validScopeAsset(host)
        ) {
            return '';
        }

        return host;
    } catch {
        return '';
    }
}

function validScopeAsset(asset: string) {
    const value = asset.trim();
    const cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d|[12]\d|3[0-2])$/.exec(value);

    if (cidr) {
        return (cidr[1] || '').split('.').every((part) => Number(part) <= 255);
    }

    const host = value.startsWith('*.') ? value.slice(2) : value;

    if (value.includes('*') && !value.startsWith('*.')) {
        return false;
    }

    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
        return host.split('.').every((part) => Number(part) <= 255);
    }

    if (host.length > 253) {
        return false;
    }

    return host.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}
