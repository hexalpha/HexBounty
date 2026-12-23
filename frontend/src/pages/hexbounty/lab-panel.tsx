import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

import { type ApiRun, request } from './hexbounty-api';
import LabAnalysis, { type AssessmentAnalysis } from './lab-analysis';
import WebsiteResults, { type WebsiteState } from './website-results';

export interface LabState {
    activeExecutions?: number;
    coverage?: {
        completed: number;
        pending: number;
        phases: Array<{ phase: string; status: string; tools: string[] }>;
        tools: Array<{ tool: string; phase: string; status: string; reason: string; operationIds: string[] }>;
        limitation: string;
    };
    analysis?: AssessmentAnalysis;
    automation?: {
        error?: string;
        mode: string;
        planFingerprint?: string;
        planId?: string;
        recoveryReason?: string;
        steps?: Array<{ id: string; fingerprint: string }>;
        status: string;
    };
    budgets?: { operationsLimit: number; operationsUsed: number; plansLimit: number; plansUsed: number };
    capabilities: Array<{
        available: boolean;
        binary: string;
        name: string;
        requiresApproval: boolean;
        scopePermitted?: boolean;
    }>;
    connection: { connected: boolean; interface?: string; reason: string };
    latestReportId?: string;
    modelBusy?: boolean;
    operations: LabOperation[];
    plans: Array<{
        data: {
            error?: string;
            hint?: { summary: string };
            objective?: string;
            plan?: {
                action: string;
                outputTokens: number;
                promptTokens: number;
                question: string;
                reason: string;
                tool: string;
            };
            proposalError?: string;
            workflow?: { steps: Array<{ dependsOn: number[]; reason: string; tool: string }>; summary: string };
        };
        id: string;
        status: string;
    }>;
    reconnaissanceReport?: {
        required: boolean;
        status: string;
        reason?: string;
        report?: Record<string, unknown>;
    };
    reconnaissanceRegistry?: Array<{
        availability: string;
        localInstallation?: {
            status: string;
            version?: string;
        };
        categories: string[];
        executionState: string;
        name: string;
        toolId: null | string;
        version?: null | string;
    }>;
    scope?: {
        declaration?: string;
        dnsPort?: number;
        executionMode?: string;
        expiresAt: number;
        initialAuthorization?: boolean;
        machine: string;
        maxOperations?: number;
        methods?: string[];
        passiveProxyPort?: number;
        paths?: string[];
        permissionReference: string;
        platform: string;
        ports: number[];
        rulesUrl: string;
        scopeId?: string;
        startsAt?: number;
        targetDomain?: string;
        targetIp: string;
        tlsCaPem?: string;
        toolDefaults?: Record<string, Record<string, unknown>>;
        vpnInterface: string;
    };
    web?: WebsiteState;
}
type LabOperation = {
    cancelRequested?: boolean;
    arguments?: Record<string, unknown>;
    argv: string[];
    dependsOn?: string[];
    evidenceIntegrityValid?: boolean;
    fingerprint: string;
    id: string;
    recovery?: {
        approvalExpired: boolean;
        automaticRedispatchAllowed: boolean;
        evidenceIntegrityValid: boolean;
        outcome: string;
        process: { reason: string; state: string };
        resolution?: { note: string; outcome: string };
    };
    result?: LabResult;
    review?: { confidence: string; disposition: string; note: string; severity: string };
    status: string;
    targetIp: string;
    tool: string;
    verified: boolean;
};
type LabResult = {
    durationMs?: number;
    evidenceChecksum?: string;
    evidenceId?: string;
    exitCode?: number;
    failureClass?: string;
    finishedAt?: number;
    observations?: Array<Record<string, unknown>>;
    outputTruncated?: boolean;
    sha256?: string;
    startedAt?: number;
    stderr?: string;
    stdout?: string;
};

export default function LabPanel({ onScopedMode, run }: { onScopedMode?: (value: boolean) => void; run: ApiRun }) {
    const base = `/runs/${encodeURIComponent(run.id)}/lab`;
    const [state, setState] = useState<LabState>();
    const [now, setNow] = useState(() => Date.now());
    const [error, setError] = useState('');
    const [pending, setPending] = useState(false);
    const [platform, setPlatform] = useState('LOCAL_LAB');
    const [executionMode, setExecutionMode] = useState('MANUAL');
    const [targetIp, setTargetIp] = useState(run.target);
    const [targetDomain, setTargetDomain] = useState(/^\d+\.\d+\.\d+\.\d+$/.test(run.target) ? '' : run.target);
    const [dnsPort, setDnsPort] = useState('');
    const [passivePort, setPassivePort] = useState('');
    const [tlsCa, setTlsCa] = useState('');
    const [defaultHttpPort, setDefaultHttpPort] = useState('');
    const [defaultTlsPort, setDefaultTlsPort] = useState('');
    const [cliProfile, setCliProfile] = useState('identity');
    const [reviewedProfiles, setReviewedProfiles] = useState(['identity']);
    const [profileError, setProfileError] = useState('');
    useEffect(() => {
        let alive = true;
        void request<{ reviewedProfiles?: string[] }>('/kali/capabilities?limit=1')
            .then((data) => {
                if (alive && data.reviewedProfiles?.length) {
                    const names = data.reviewedProfiles;
                    setReviewedProfiles(names);
                    setCliProfile((current) => (names.includes(current) ? current : 'identity'));
                    setProfileError('');
                }
            })
            .catch(() => {
                if (alive) {
                    setProfileError('Profile registry unavailable; only previously loaded profiles are shown.');
                }
            });

        return () => {
            alive = false;
        };
    }, []);
    const [sqlPath, setSqlPath] = useState('/item');
    const [sqlParameter, setSqlParameter] = useState('id');
    const [editingScope, setEditingScope] = useState(false);
    const [declaration, setDeclaration] = useState('');
    const [providerRules, setProviderRules] = useState(false);
    const [passiveSources, setPassiveSources] = useState(false);
    const [machine, setMachine] = useState('');
    const [ports, setPorts] = useState('');
    const [paths, setPaths] = useState('/');
    const [requestPath, setRequestPath] = useState('/');
    const [expires, setExpires] = useState('');
    const [starts, setStarts] = useState('');
    const [vpn, setVpn] = useState('');
    const [permission, setPermission] = useState('');
    const [assigned, setAssigned] = useState(false);
    const [ai, setAI] = useState(false);
    const [planningMode, setPlanningMode] = useState('semi-automatic');
    const [maxTasks, setMaxTasks] = useState(4);
    const [maxOperations, setMaxOperations] = useState(16);
    const [requireRecon, setRequireRecon] = useState(true);
    const [methods, setMethods] = useState(['lab_nmap', 'lab_curl', 'lab_openssl', 'lab_nuclei']);
    const [reviewNote, setReviewNote] = useState('');
    const [reviewSeverity, setReviewSeverity] = useState('info');
    const [reviewConfidence, setReviewConfidence] = useState('medium');
    const [objective, setObjective] = useState('');
    const [tool, setTool] = useState('lab_nmap');
    const [port, setPort] = useState('');
    const [scheme, setScheme] = useState('http');
    const [selected, setSelected] = useState<LabOperation>();
    const [report, setReport] = useState('');
    const refresh = useCallback(
        async (signal?: AbortSignal) => {
            const data = await request<LabState>(base, { signal });

            if (!signal?.aborted) {
                setState(data);

                if (data.web) {
                    setTool((current) =>
                        data.capabilities.some(
                            (cap) => cap.name === current && cap.available && cap.scopePermitted !== false,
                        )
                            ? current
                            : data.capabilities.find((cap) => cap.available && cap.scopePermitted !== false)?.name ||
                              current,
                    );
                }
            }
        },
        [base],
    );
    useEffect(() => {
        const controller = new AbortController();
        void request<LabState>(base, { signal: controller.signal })
            .then((data) => {
                if (!controller.signal.aborted) {
                    setState(data);

                    if (data.web) {
                        setTool((current) =>
                            data.capabilities.some(
                                (cap) => cap.name === current && cap.available && cap.scopePermitted !== false,
                            )
                                ? current
                                : data.capabilities.find((cap) => cap.available && cap.scopePermitted !== false)
                                      ?.name || current,
                        );
                    }
                }
            })
            .catch(() => {
                if (!controller.signal.aborted) {
                    setError('Lab registry unavailable; network execution is disabled.');
                }
            });

        return () => controller.abort();
    }, [base]);
    useEffect(() => {
        if (!state?.scope) {
            return;
        }

        const timer = window.setInterval(() => setNow(Date.now()), 1000);

        return () => window.clearInterval(timer);
    }, [state?.scope]);
    useEffect(() => {
        onScopedMode?.(!!state?.scope?.initialAuthorization);
    }, [state?.scope?.initialAuthorization, onScopedMode]);
    const active =
        ['awaiting_plan_approval', 'paused', 'running'].includes(state?.automation?.status || '') ||
        pending ||
        state?.modelBusy ||
        state?.operations.some((op) => op.status === 'running') ||
        state?.plans.some((plan) => plan.status === 'running');
    useEffect(() => {
        if (!active) {
            return;
        }

        const controller = new AbortController();
        const timer = window.setInterval(() => {
            void refresh(controller.signal).catch(() => undefined);
        }, 1500);

        return () => {
            window.clearInterval(timer);
            controller.abort();
        };
    }, [active, refresh]);

    const act = async (path: string, body?: unknown) => {
        setPending(true);
        setError('');

        try {
            const result = await request<{ id?: string }>(base + path, {
                body: JSON.stringify(body ?? {}),
                method: 'POST',
            });

            if (path === '/report' && result.id) {
                setReport(result.id);
            }

            await refresh();

            if (path === '/scope') {
                setEditingScope(false);
            }
        } catch (reason) {
            setError(reason instanceof Error ? reason.message : 'Lab action failed');
        } finally {
            setPending(false);
        }
    };

    const register = () =>
        act('/scope', {
            aiAuthorized: ai,
            assignmentConfirmed: assigned,
            executionMode: !['htb', 'thm'].includes(platform) ? executionMode : undefined,
            expiresAt: expires ? new Date(expires).getTime() / 1000 : undefined,
            initialAuthorization: !['htb', 'thm'].includes(platform) && assigned && ai,
            machine,
            permissionReference: permission,
            platform,
            ports: ports.split(',').map((p) => Number(p.trim())),
            targetIp,
            ...(['htb', 'thm'].includes(platform)
                ? {}
                : {
                      declaration,
                      maxOperations,
                      methods,
                      passiveSourcesConfirmed: passiveSources,
                      paths: paths.split(',').map((path) => path.trim()),
                      providerRulesConfirmed: providerRules,
                      startsAt: starts ? new Date(starts).getTime() / 1000 : Math.floor(Date.now() / 1000) - 1,
                      targetDomain,
                      requireReconnaissanceReport: methods.includes('lab_subfinder') && requireRecon,
                      ...(dnsPort ? { dnsPort: Number(dnsPort) } : {}),
                      ...(passivePort ? { passiveProxyPort: Number(passivePort) } : {}),
                      ...(tlsCa.trim() ? { tlsCaPem: tlsCa.trim() } : {}),
                      toolDefaults: {
                          ...(defaultHttpPort
                              ? {
                                    ...(methods.includes('lab_curl')
                                        ? {
                                              lab_curl: {
                                                  path: paths.split(',')[0]?.trim() || '/',
                                                  port: Number(defaultHttpPort),
                                                  scheme: 'http',
                                              },
                                          }
                                        : {}),
                                    ...(methods.includes('lab_whatweb') ? { lab_whatweb: { port: Number(defaultHttpPort) } } : {}),
                                    ...(methods.includes('lab_httpx')
                                        ? { lab_httpx: { port: Number(defaultHttpPort), scheme: 'http' } }
                                        : {}),
                                    ...(methods.includes('lab_nuclei')
                                        ? { lab_nuclei: { port: Number(defaultHttpPort), scheme: 'http' } }
                                        : {}),
                                }
                              : {}),
                          ...(defaultTlsPort && methods.includes('lab_openssl')
                              ? { lab_openssl: { port: Number(defaultTlsPort) } }
                              : {}),
                          ...(methods.includes('lab_cli') ? { lab_cli: { profileId: cliProfile } } : {}),
                          ...(methods.includes('lab_sqlmap')
                              ? {
                                    lab_sqlmap: {
                                        parameter: sqlParameter,
                                        path: sqlPath,
                                        port: Number(defaultHttpPort),
                                    },
                                }
                              : {}),
                          ...(dnsPort && methods.includes('lab_dig') ? { lab_dig: { port: Number(dnsPort) } } : {}),
                          ...(methods.includes('lab_subfinder') ? { lab_subfinder: {} } : {}),
                      },
                  }),
            vpnInterface: vpn,
        });
    const scope = state?.scope;
    const liveLease = !!scope && (scope.startsAt ?? 0) * 1000 <= now && scope.expiresAt * 1000 > now;
    const propose = () =>
        act(
            '/operations',
            tool === 'lab_nmap'
                ? { ports: scope?.ports, tool }
                : [
                        'lab_browser',
                        'lab_cli',
                        'lab_replay',
                        'lab_sqlmap',
                        'lab_subfinder',
                        'lab_train',
                        'lab_web',
                    ].includes(tool)
                  ? { tool }
                  : ['lab_dig', 'lab_openssl', 'lab_whois'].includes(tool)
                    ? { port: Number(port), tool }
                    : { port: Number(port), scheme, tool, ...(tool === 'lab_curl' ? { path: requestPath } : {}) },
        );

    return (
        <Card className="border-red-500/20 bg-black/10">
            <CardHeader>
                <CardTitle>Authorized lab assessment</CardTitle>
                <CardDescription>
                    Exact operator scope, expiring authority and the selected operating mode govern execution. No lab is
                    assumed or automatically spawned.
                </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
                <p role="status">
                    Lab connection: {state?.connection.reason ?? 'Checking registry; execution disabled'}
                </p>
                {state?.reconnaissanceReport?.required && (
                    <section aria-label="Reconnaissance checkpoint" className="rounded border p-3">
                        <p>Reconnaissance report · {state.reconnaissanceReport.status}</p>
                        {state.reconnaissanceReport.reason && <p>{state.reconnaissanceReport.reason}</p>}
                        {state.reconnaissanceReport.report && (
                            <details>
                                <summary>View reconnaissance report</summary>
                                <pre className="max-h-72 overflow-auto whitespace-pre-wrap text-xs">
                                    {JSON.stringify(state.reconnaissanceReport.report, null, 2)}
                                </pre>
                            </details>
                        )}
                    </section>
                )}
                {error && (
                    <p
                        className="text-destructive"
                        role="alert"
                    >
                        {error}
                    </p>
                )}
                <Button
                    disabled={pending}
                    onClick={() => {
                        void refresh().catch(() => setError('Lab registry unavailable'));
                    }}
                    variant="outline"
                >
                    Refresh lab status
                </Button>
                {scope && !editingScope ? (
                    <div className="rounded-lg border p-3 text-sm">
                        <p>
                            {scope.platform} · {scope.machine} · Target {scope.targetIp}
                        </p>
                        <p>
                            Permitted ports: {scope.ports.join(', ')} · Interface: {scope.vpnInterface}
                        </p>
                        <p>
                            Expires: {new Date(scope.expiresAt * 1000).toLocaleString()} ·{' '}
                            {liveLease ? 'Lease current' : 'Expired: execution disabled'}
                        </p>
                        <p>Permission reference: {scope.permissionReference}</p>
                        <Button
                            disabled={pending}
                            onClick={() => {
                                setEditingScope(true);
                                setPlatform(scope.platform);
                                setTargetIp(scope.targetIp);
                                setTargetDomain(scope.targetDomain ?? '');
                                setPorts(scope.ports.join(','));
                                setPaths(scope.paths?.join(',') ?? '/');
                                setMachine(scope.machine);
                                setPermission(scope.permissionReference);
                                setDeclaration(scope.declaration ?? '');
                                setDnsPort(scope.dnsPort?.toString() ?? '');
                                setPassivePort(scope.passiveProxyPort?.toString() ?? '');
                                setTlsCa(scope.tlsCaPem ?? '');
                                setAssigned(false);
                                setAI(false);
                                setProviderRules(false);
                                setExpires('');
                                setStarts('');
                            }}
                            variant="outline"
                        >
                            Replace scope / renew window
                        </Button>
                        <Button
                            disabled={pending || !liveLease || !scope.scopeId}
                            onClick={() => void act('/scope/revoke', { scopeId: scope.scopeId })}
                            variant="outline"
                        >
                            Revoke scope and cancel pending operations
                        </Button>
                        {scope.declaration && <p>Authorization declaration: {scope.declaration}</p>}
                        {scope.methods && (
                            <p>
                                Methods: {scope.methods.join(', ')} · Paths: {scope.paths?.join(', ')} · Budget:{' '}
                                {scope.maxOperations} operations
                            </p>
                        )}
                        {scope.targetDomain && (
                            <p>
                                Exact domain pinned to {scope.targetIp}: {scope.targetDomain}
                            </p>
                        )}
                        {scope.rulesUrl.startsWith('https://') ? (
                            <a
                                className="underline"
                                href={scope.rulesUrl}
                                rel="noreferrer"
                                target="_blank"
                            >
                                Platform rules
                            </a>
                        ) : (
                            <p>Provider requirements confirmed by the operator.</p>
                        )}
                    </div>
                ) : (
                    <form
                        className="grid gap-3 rounded-lg border p-3 text-sm sm:grid-cols-2"
                        onSubmit={(event) => {
                            event.preventDefault();
                            void register();
                        }}
                    >
                        <p className="sm:col-span-2">
                            No authorized target registered. Declare ownership or authorization and confirm provider
                            requirements. HTB/THM additionally require express AI permission. Never enter credentials
                            here.
                        </p>
                        <label>
                            Platform
                            <select
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => {
                                    setPlatform(e.target.value);

                                    if (e.target.value !== 'LOCAL_LAB') {
                                        setPassiveSources(false);
                                        setPassivePort('');
                                        setMethods((current) => current.filter((method) => method !== 'lab_subfinder'));
                                    }
                                }}
                                value={platform}
                            >
                                <option value="LOCAL_LAB">Owned local lab</option>
                                <option value="OWNED_REMOTE_LAB">Owned remote lab</option>
                                <option value="AUTHORIZED_BUG_BOUNTY">Authorized bug bounty</option>
                                <option value="PRIVATE_ASSESSMENT">Private assessment</option>
                                <option value="htb">Hack The Box</option>
                                <option value="thm">TryHackMe</option>
                            </select>
                        </label>
                        {['htb', 'thm'].includes(platform) && (
                            <label>
                                Express platform AI permission reference
                                <input
                                    aria-label="Platform permission reference"
                                    className="bg-background block w-full rounded border p-2"
                                    onChange={(e) => setPermission(e.target.value)}
                                    required
                                    value={permission}
                                />
                            </label>
                        )}
                        <label>
                            Assigned machine
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setMachine(e.target.value)}
                                value={machine}
                            />
                        </label>
                        <label>
                            Exact run target
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setTargetIp(e.target.value)}
                                value={targetIp}
                            />
                        </label>
                        <label>
                            Planning HTTP port (must be permitted)
                            <input
                                aria-label="Planning HTTP port"
                                max={65535}
                                min={1}
                                onChange={(e) => setDefaultHttpPort(e.target.value)}
                                type="number"
                                value={defaultHttpPort}
                            />
                        </label>
                        <label>
                            Planning TLS port (must be permitted)
                            <input
                                aria-label="Planning TLS port"
                                max={65535}
                                min={1}
                                onChange={(e) => setDefaultTlsPort(e.target.value)}
                                type="number"
                                value={defaultTlsPort}
                            />
                        </label>
                        <label>
                            Exact domain (must also be an allowed run asset)
                            <input
                                aria-label="Exact domain"
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setTargetDomain(e.target.value)}
                                value={targetDomain}
                            />
                        </label>
                        {platform === 'LOCAL_LAB' && (
                            <>
                                <label>
                                    Controlled DNS port (.test domain only)
                                    <input
                                        aria-label="Controlled DNS port"
                                        max={65535}
                                        min={1}
                                        onChange={(e) => setDnsPort(e.target.value)}
                                        type="number"
                                        value={dnsPort}
                                    />
                                </label>
                                <label>
                                    Owned nonforwarding passive fixture proxy port
                                    <input
                                        aria-label="Passive fixture proxy port"
                                        max={65535}
                                        min={1}
                                        onChange={(e) => setPassivePort(e.target.value)}
                                        type="number"
                                        value={passivePort}
                                    />
                                </label>
                            </>
                        )}
                        <label className="sm:col-span-2">
                            Optional public CA certificate (never private keys)
                            <textarea
                                aria-label="Public CA certificate"
                                className="bg-background block w-full rounded border p-2"
                                maxLength={8192}
                                onChange={(e) => setTlsCa(e.target.value)}
                                value={tlsCa}
                            />
                        </label>
                        <label>
                            Permitted ports (comma separated)
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setPorts(e.target.value)}
                                required
                                value={ports}
                            />
                        </label>
                        <label>
                            Testing window start (optional; defaults to now)
                            <input
                                aria-label="Testing window start"
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setStarts(e.target.value)}
                                type="datetime-local"
                                value={starts}
                            />
                        </label>
                        <label>
                            Session expiry (optional; default one hour)
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setExpires(e.target.value)}
                                type="datetime-local"
                                value={expires}
                            />
                        </label>
                        <label>
                            Approved network interface
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setVpn(e.target.value)}
                                placeholder="lo for local; exact interface for remote"
                                required
                                value={vpn}
                            />
                        </label>
                        <label className="sm:col-span-2">
                            Authorization declaration
                            <input
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setDeclaration(e.target.value)}
                                placeholder="I own this isolated target or have explicit permission for this assessment."
                                value={declaration}
                            />
                        </label>
                        <label>
                            Operating mode
                            <select
                                aria-label="Operating mode"
                                className="bg-background rounded border p-2"
                                onChange={(e) => setExecutionMode(e.target.value)}
                                value={executionMode}
                            >
                                <option value="MANUAL">Manual — choose and launch actions</option>
                                <option value="ASSISTED">Assisted — approve the initial plan</option>
                                <option value="AUTONOMOUS">Autonomous — execute within this approved scope</option>
                            </select>
                        </label>
                        <label className="sm:col-span-2">
                            <input
                                checked={assigned && ai && providerRules}
                                onChange={(e) => {
                                    setAssigned(e.target.checked);
                                    setAI(e.target.checked);
                                    setProviderRules(e.target.checked);

                                    if (e.target.checked && !declaration) {
                                        setDeclaration(
                                            'I am authorized to assess this exact target using the selected methods and limits, including applicable provider requirements.',
                                        );
                                    }
                                }}
                                type="checkbox"
                            />{' '}
                            I authorize this assessment for the exact target, methods and limits, including applicable
                            provider requirements.
                        </label>
                        <label>
                            Allowed paths (comma separated)
                            <input
                                aria-label="Allowed paths"
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setPaths(e.target.value)}
                                value={paths}
                            />
                        </label>
                        <label>
                            Operation budget (1–16)
                            <input
                                aria-label="Operation budget"
                                max={16}
                                min={1}
                                onChange={(e) => setMaxOperations(Number(e.target.value))}
                                type="number"
                                value={maxOperations}
                            />
                        </label>
                        <label>
                            Reviewed dedicated CLI profile
                            {profileError && <span role="status">{profileError}</span>}
                            <select
                                aria-label="Reviewed CLI profile"
                                className="block bg-black p-2"
                                onChange={(e) => setCliProfile(e.target.value)}
                                value={cliProfile}
                            >
                                {reviewedProfiles.map((p) => (
                                    <option key={p}>{p}</option>
                                ))}
                            </select>
                        </label>
                        <label>
                            Owned SQLmap exact path
                            <input
                                aria-label="Owned SQLmap path"
                                className="block bg-black p-2"
                                onChange={(e) => setSqlPath(e.target.value)}
                                value={sqlPath}
                            />
                        </label>
                        <label>
                            Owned SQLmap parameter
                            <input
                                aria-label="Owned SQLmap parameter"
                                className="block bg-black p-2"
                                onChange={(e) => setSqlParameter(e.target.value)}
                                value={sqlParameter}
                            />
                        </label>
                        <fieldset className="sm:col-span-2">
                            <legend>Permitted methods</legend>
                            <label>
                                <input
                                    checked={passiveSources}
                                    disabled={platform !== 'LOCAL_LAB'}
                                    onChange={(e) => setPassiveSources(e.target.checked)}
                                    type="checkbox"
                                />{' '}
                                I authorize passive discovery through the owned nonforwarding fixture mediator;
                                discovered assets remain outside active scope.
                            </label>
                            <p className="text-muted-foreground">
                                External passive services are disabled until provider, credentials and data-sharing
                                permission are separately approved. Network tool rates remain capped at one
                                request/second where supported, with one command start/second and twelve starts/minute.
                            </p>
                            {[
                                'lab_cli',
                                'lab_sqlmap',
                                'lab_nmap',
                                'lab_curl',
                                'lab_openssl',
                                'lab_nuclei',
                                'lab_dig',
                                'lab_whois',
                                'lab_httpx',
                                'lab_whatweb',
                                'lab_subfinder',
                            ].map((name) => (
                                <label
                                    className="mr-3 inline-block"
                                    key={name}
                                >
                                    <input
                                        checked={methods.includes(name)}
                                        disabled={name === 'lab_subfinder' && platform !== 'LOCAL_LAB'}
                                        onChange={(e) =>
                                            setMethods(
                                                e.target.checked
                                                    ? [...methods, name]
                                                    : methods.filter((method) => method !== name),
                                            )
                                        }
                                        type="checkbox"
                                    />{' '}
                                    {name}
                                </label>
                            ))}
                        </fieldset>
                        {methods.includes('lab_subfinder') && (
                            <label className="block">
                                <input checked={requireRecon} onChange={(e) => setRequireRecon(e.target.checked)} type="checkbox" />{' '}
                                Require a reconnaissance report before active tools
                            </label>
                        )}
                        <Button
                            disabled={
                                pending ||
                                !assigned ||
                                !ai ||
                                !/^\d+\.\d+\.\d+\.\d+$/.test(targetIp) ||
                                (!['htb', 'thm'].includes(platform) && (!providerRules || declaration.length < 12))
                            }
                            type="submit"
                        >
                            Register scope only
                        </Button>
                    </form>
                )}
                <div className="space-y-3">
                    <h3 className="font-semibold">Heretic assessment plan</h3>
                    {state?.automation && (
                        <div className="space-y-2 rounded border p-3 text-sm">
                            <p>
                                Operating mode: {state.automation.mode} · Assessment: {state.automation.status}
                            </p>
                            {state.automation.error && <p role="alert">{state.automation.error}</p>}
                            {state.automation.recoveryReason && <p>{state.automation.recoveryReason}</p>}
                            {state.automation.status === 'awaiting_plan_approval' && (
                                <Button
                                    disabled={pending || !liveLease}
                                    onClick={() =>
                                        void act('/assessment', {
                                            action: 'approve_plan',
                                            fingerprint: state.automation?.planFingerprint,
                                            planId: state.automation?.planId,
                                        })
                                    }
                                >
                                    Approve initial plan and start
                                </Button>
                            )}
                            {state.automation.status === 'running' && (
                                <Button
                                    onClick={() => void act('/assessment', { action: 'pause' })}
                                    variant="outline"
                                >
                                    Pause after active tools finish
                                </Button>
                            )}
                            {state.automation.status === 'paused' && (
                                <Button
                                    disabled={pending || !liveLease}
                                    onClick={() => void act('/assessment', { action: 'resume' })}
                                >
                                    Resume validated pending steps
                                </Button>
                            )}
                            {['awaiting_plan_approval', 'cancelled', 'failed', 'paused', 'running'].includes(
                                state.automation.status,
                            ) && (
                                <Button
                                    onClick={() => void act('/assessment', { action: 'cancel' })}
                                    variant="outline"
                                >
                                    Cancel assessment
                                </Button>
                            )}
                        </div>
                    )}
                    {state?.latestReportId && (
                        <Link
                            className="text-red-300 underline"
                            to="/reports"
                        >
                            Persisted assessment report: {state.latestReportId}
                        </Link>
                    )}
                    {state?.budgets && (
                        <p className="text-xs">
                            Operations {state.budgets.operationsUsed}/{state.budgets.operationsLimit} · Plans{' '}
                            {state.budgets.plansUsed}/{state.budgets.plansLimit} · Model context 2048 tokens; output 256
                            tokens per request.
                        </p>
                    )}
                    {state?.analysis?.replanningSuggested && (
                        <p>
                            Failed or uncertain operations require review. Replanning uses the latest persisted
                            observations and cannot grant approval.
                        </p>
                    )}
                    <Button
                        disabled={
                            !liveLease ||
                            ['awaiting_plan_approval', 'cancelled', 'failed', 'paused', 'running'].includes(
                                state?.automation?.status || '',
                            ) ||
                            pending ||
                            state?.plans.some((plan) => plan.status === 'running') ||
                            !state?.plans.length ||
                            (state?.budgets && state.budgets.plansUsed >= state.budgets.plansLimit)
                        }
                        onClick={() =>
                            void act('/plan', {
                                maxTasks,
                                mode: planningMode,
                                objective:
                                    objective ||
                                    state?.plans.at(-1)?.data.objective ||
                                    'Review observed results and suggest only necessary supported next steps.',
                            })
                        }
                        variant="outline"
                    >
                        Replan / resume from persisted evidence
                    </Button>
                    {!scope?.initialAuthorization && (
                        <label>
                            Planning mode
                            <select
                                aria-label="Planning mode"
                                className="bg-background rounded border p-2"
                                onChange={(e) => setPlanningMode(e.target.value)}
                                value={planningMode}
                            >
                                <option value="manual">Manual</option>
                                <option value="semi-automatic">Semi-automatic planning</option>
                                <option value="automatic">Automatic planning; commands require approval</option>
                            </select>
                        </label>
                    )}
                    <label>
                        Maximum plan tasks
                        <input
                            aria-label="Maximum plan tasks"
                            max={4}
                            min={1}
                            onChange={(e) => setMaxTasks(Number(e.target.value))}
                            type="number"
                            value={maxTasks}
                        />
                    </label>
                    <label>
                        Assessment objective
                        <input
                            className="bg-background block w-full rounded border p-2"
                            maxLength={500}
                            onChange={(e) => setObjective(e.target.value)}
                            value={objective}
                        />
                    </label>
                    <Button
                        disabled={!liveLease || pending || state?.modelBusy || !objective.trim()}
                        onClick={() => void act('/plan', { maxTasks, mode: planningMode, objective })}
                    >
                        Request bounded Heretic plan
                    </Button>
                    {state?.plans.map((plan) => (
                        <div
                            className="rounded border p-3 text-xs"
                            key={plan.id}
                        >
                            <p>
                                {plan.status} · {plan.id}
                            </p>
                            <p>{plan.data.objective}</p>
                            {plan.data.proposalError && <p role="status">{plan.data.proposalError}</p>}
                            {plan.status === 'running' && (
                                <Button
                                    onClick={() => void act(`/plans/${plan.id}/cancel`)}
                                    variant="outline"
                                >
                                    Cancel planning
                                </Button>
                            )}
                            <p>
                                {plan.data.hint ? 'Learning hint (no execution)' : plan.data.plan?.tool} ·{' '}
                                {plan.data.hint?.summary ?? plan.data.plan?.reason ?? plan.data.error}
                            </p>
                            <p>{plan.data.plan?.question}</p>
                            {plan.data.workflow && (
                                <ol>
                                    {plan.data.workflow.steps.map((step, index) => (
                                        <li key={`${plan.id}-${index}`}>
                                            {index + 1}. {step.tool}: {step.reason} · dependencies:{' '}
                                            {step.dependsOn.map((dep) => dep + 1).join(', ') || 'none'}
                                        </li>
                                    ))}
                                </ol>
                            )}
                            {plan.data.plan && (
                                <p>Tokens: {plan.data.plan.promptTokens + plan.data.plan.outputTokens}</p>
                            )}
                        </div>
                    ))}
                </div>
                <div className="space-y-3">
                    <h3 className="font-semibold">Propose a scoped host operation</h3>
                    {tool === 'lab_curl' && (
                        <label>
                            Exact approved request path
                            <input
                                aria-label="Request path"
                                className="bg-background rounded border p-2"
                                onChange={(e) => setRequestPath(e.target.value)}
                                value={requestPath}
                            />
                        </label>
                    )}
                    <select
                        aria-label="Lab tool"
                        className="bg-background rounded border p-2"
                        onChange={(e) => setTool(e.target.value)}
                        value={tool}
                    >
                        {(state?.capabilities ?? []).map((cap) => (
                            <option
                                disabled={!cap.available || cap.scopePermitted === false}
                                key={cap.name}
                                value={cap.name}
                            >
                                {cap.name} · {cap.available ? 'installed' : 'unavailable'}
                            </option>
                        ))}
                    </select>
                    {!['lab_browser', 'lab_nmap', 'lab_replay', 'lab_subfinder', 'lab_train', 'lab_web'].includes(
                        tool,
                    ) && (
                        <select
                            aria-label="Lab port"
                            className="bg-background rounded border p-2"
                            onChange={(e) => setPort(e.target.value)}
                            value={port}
                        >
                            <option value="">Select permitted port</option>
                            {scope?.ports.map((p) => (
                                <option
                                    key={p}
                                    value={p}
                                >
                                    {p}
                                </option>
                            ))}
                        </select>
                    )}
                    {['lab_curl', 'lab_httpx', 'lab_nuclei'].includes(tool) && (
                        <select
                            aria-label="Lab HTTP scheme"
                            className="bg-background rounded border p-2"
                            onChange={(e) => setScheme(e.target.value)}
                            value={scheme}
                        >
                            <option value="http">HTTP</option>
                            <option value="https">HTTPS with certificate verification</option>
                        </select>
                    )}
                    <Button
                        disabled={
                            !liveLease ||
                            ['awaiting_plan_approval', 'cancelled', 'failed', 'paused', 'running'].includes(
                                state?.automation?.status || '',
                            ) ||
                            pending ||
                            !state?.capabilities.some(
                                (cap) => cap.name === tool && cap.available && cap.scopePermitted !== false,
                            ) ||
                            (![
                                'lab_browser',
                                'lab_cli',
                                'lab_nmap',
                                'lab_replay',
                                'lab_sqlmap',
                                'lab_subfinder',
                                'lab_train',
                                'lab_web',
                            ].includes(tool) &&
                                !port)
                        }
                        onClick={() => void propose()}
                    >
                        Propose command for approval
                    </Button>
                </div>
                <h3 className="font-semibold">Execution history, live output and evidence</h3>
                <label>
                    Review rationale
                    <input
                        aria-label="Review rationale"
                        className="bg-background block w-full rounded border p-2"
                        maxLength={1000}
                        onChange={(e) => setReviewNote(e.target.value)}
                        value={reviewNote}
                    />
                </label>
                <label>
                    Reviewed severity
                    <select
                        aria-label="Reviewed severity"
                        className="bg-background rounded border p-2"
                        onChange={(e) => setReviewSeverity(e.target.value)}
                        value={reviewSeverity}
                    >
                        {['info', 'low', 'medium', 'high', 'critical'].map((value) => (
                            <option key={value}>{value}</option>
                        ))}
                    </select>
                </label>
                <label>
                    Review confidence
                    <select
                        aria-label="Review confidence"
                        className="bg-background rounded border p-2"
                        onChange={(e) => setReviewConfidence(e.target.value)}
                        value={reviewConfidence}
                    >
                        {['low', 'medium', 'high'].map((value) => (
                            <option key={value}>{value}</option>
                        ))}
                    </select>
                </label>
                {!state?.operations.length && (
                    <p className="text-muted-foreground text-sm">No lab operation has been proposed or executed.</p>
                )}
                {state?.operations.map((op) => (
                    <div
                        className="space-y-2 rounded border p-3 text-xs"
                        key={op.id}
                    >
                        <p>
                            {op.tool} · {op.status} · {op.id}
                        </p>
                        <code className="block break-all">{op.argv.join(' ')}</code>
                        <p>Exact fingerprint: {op.fingerprint}</p>
                        <p>Dependencies: {op.dependsOn?.join(', ') || 'none'}</p>
                        {op.status === 'proposed' &&
                            scope?.initialAuthorization &&
                            scope.executionMode === 'MANUAL' && (
                                <Button
                                    disabled={pending || !liveLease}
                                    onClick={() => void act(`/operations/${op.id}/launch`)}
                                >
                                    Launch authorized operation
                                </Button>
                            )}
                        {op.status === 'proposed' && !scope?.initialAuthorization && (
                            <Button
                                disabled={pending || !liveLease}
                                onClick={() =>
                                    void act(`/operations/${op.id}/approve`, { fingerprint: op.fingerprint })
                                }
                            >
                                Approve exact lab command
                            </Button>
                        )}
                        {op.status === 'approved' && !scope?.initialAuthorization && (
                            <Button
                                disabled={
                                    pending ||
                                    !liveLease ||
                                    !state.connection.connected ||
                                    op.dependsOn?.some(
                                        (id) =>
                                            !state.operations.some(
                                                (previous) => previous.id === id && previous.status === 'complete',
                                            ),
                                    )
                                }
                                onClick={() => void act(`/operations/${op.id}/execute`)}
                            >
                                Execute approved operation
                            </Button>
                        )}
                        {['approved', 'proposed', 'running'].includes(op.status) && (
                            <Button
                                onClick={() => void act(`/operations/${op.id}/cancel`)}
                                variant="outline"
                            >
                                Cancel lab operation
                            </Button>
                        )}
                        {['cancelled', 'failed', 'interrupted'].includes(op.status) && op.arguments && (
                            <Button
                                disabled={!liveLease || pending}
                                onClick={() =>
                                    void act('/operations', {
                                        ...op.arguments,
                                        reuseExisting: false,
                                        ...(op.status === 'interrupted' ? { retryOf: op.id } : {}),
                                    })
                                }
                                variant="outline"
                            >
                                Propose fresh retry (approval required)
                            </Button>
                        )}
                        {op.status === 'needs_review' && (
                            <div className="space-y-2">
                                <p>Execution outcome is uncertain. Automatic redispatch is blocked.</p>
                                <Button
                                    disabled={pending || reviewNote.trim().length < 8}
                                    onClick={() =>
                                        void act(`/operations/${op.id}/recover`, {
                                            action: 'inspect',
                                            note: reviewNote,
                                        })
                                    }
                                    variant="outline"
                                >
                                    Reconcile execution state
                                </Button>
                                <Button
                                    disabled={
                                        pending ||
                                        reviewNote.trim().length < 8 ||
                                        !op.recovery ||
                                        op.recovery.process.state === 'alive'
                                    }
                                    onClick={() =>
                                        void act(`/operations/${op.id}/recover`, {
                                            action: 'close_unknown',
                                            note: reviewNote,
                                        })
                                    }
                                    variant="outline"
                                >
                                    Close review with unknown outcome
                                </Button>
                            </div>
                        )}
                        {op.recovery && (
                            <div>
                                <p>
                                    Process: {op.recovery.process.state} · {op.recovery.process.reason}
                                </p>
                                <p>
                                    Outcome: {op.recovery.outcome} · Approval:{' '}
                                    {op.recovery.approvalExpired ? 'expired' : 'retained for audit only'} · Evidence:{' '}
                                    {op.recovery.evidenceIntegrityValid ? 'intact' : 'incomplete'}
                                </p>
                                {op.recovery.resolution && (
                                    <p>
                                        Review closed: {op.recovery.resolution.note}. A fresh proposal and approval are
                                        required to retry.
                                    </p>
                                )}
                            </div>
                        )}
                        {op.evidenceIntegrityValid === false && op.status === 'complete' && (
                            <p role="alert">Evidence integrity failed; this output cannot support a finding.</p>
                        )}
                        {op.result && (
                            <>
                                <p>
                                    Exit {op.result.exitCode ?? 'pending'} · {op.result.durationMs ?? 0} ms ·{' '}
                                    {op.result.evidenceId}
                                </p>
                                <pre className="max-h-64 overflow-auto whitespace-pre-wrap">{op.result.stdout}</pre>
                                <pre className="text-destructive max-h-48 overflow-auto whitespace-pre-wrap">
                                    {op.result.stderr}
                                </pre>
                                {op.result.outputTruncated && (
                                    <p>Bounded live preview; open full evidence for complete retained output.</p>
                                )}
                                <pre className="overflow-auto">{JSON.stringify(op.result.observations, null, 2)}</pre>
                            </>
                        )}
                        <Button
                            onClick={() => {
                                void request<LabOperation>(`${base}/operations/${op.id}`)
                                    .then(setSelected)
                                    .catch(() => setError('Evidence unavailable'));
                            }}
                            variant="outline"
                        >
                            Open full lab evidence
                        </Button>
                        {op.status === 'complete' && !op.verified && (
                            <Button
                                disabled={pending}
                                onClick={() => void act(`/operations/${op.id}/verify`)}
                            >
                                Verify observed evidence
                            </Button>
                        )}
                        {op.status === 'complete' && (
                            <div className="flex flex-wrap gap-2">
                                {['confirmed_observation', 'false_positive', 'needs_review'].map((disposition) => (
                                    <Button
                                        disabled={pending || reviewNote.trim().length < 8}
                                        key={disposition}
                                        onClick={() =>
                                            void act(`/operations/${op.id}/review`, {
                                                confidence: reviewConfidence,
                                                disposition,
                                                note: reviewNote,
                                                severity: reviewSeverity,
                                            })
                                        }
                                    >
                                        {disposition.replaceAll('_', ' ')}
                                    </Button>
                                ))}
                            </div>
                        )}
                        {op.review && (
                            <p>
                                Review: {op.review.disposition} · {op.review.severity} · confidence{' '}
                                {op.review.confidence} · {op.review.note}
                            </p>
                        )}
                        {op.verified && <p>Operator-verified observation. No vulnerability automatically asserted.</p>}
                    </div>
                ))}
                <Button
                    disabled={pending || !state?.operations.some((op) => op.evidenceIntegrityValid)}
                    onClick={() => void act('/report/draft')}
                >
                    Generate evidence-backed draft
                </Button>
                {state?.web && (
                    <WebsiteResults
                        executionEnabled={
                            liveLease &&
                            state.automation?.mode === 'MANUAL' &&
                            !['cancelled', 'failed', 'paused'].includes(state.automation?.status || '') &&
                            state.activeExecutions === 0
                        }
                        onRefresh={refresh}
                        runId={run.id}
                        state={state.web}
                    />
                )}
                {!state?.web && (
                    <LabAnalysis
                        analysis={state?.analysis}
                        confidence={reviewConfidence}
                        onReview={(findingId, disposition) =>
                            void act('/findings/review', {
                                confidence: reviewConfidence,
                                disposition,
                                findingId,
                                note: reviewNote,
                                severity: reviewSeverity,
                            })
                        }
                        pending={pending}
                        rationale={reviewNote}
                        severity={reviewSeverity}
                    />
                )}
                {selected && (
                    <div className="rounded border p-3 text-xs">
                        <h3>Full evidence: {selected.id}</h3>
                        <pre className="max-h-96 overflow-auto whitespace-pre-wrap">{selected.result?.stdout}</pre>
                        <pre className="text-destructive overflow-auto whitespace-pre-wrap">
                            {selected.result?.stderr}
                        </pre>
                        <p>Output SHA-256: {selected.result?.sha256}</p>
                        <p>Complete evidence checksum: {selected.result?.evidenceChecksum}</p>
                        <p>
                            Started:{' '}
                            {selected.result?.startedAt
                                ? new Date(selected.result.startedAt * 1000).toLocaleString()
                                : 'not recorded'}{' '}
                            · Failure classification: {selected.result?.failureClass ?? 'none'}
                        </p>
                    </div>
                )}
                <Button
                    disabled={pending || !state?.operations.some((op) => op.verified)}
                    onClick={() => void act('/report')}
                >
                    Generate verified observation report
                </Button>
                {report && (
                    <p>
                        Report persisted: {report}.{' '}
                        <Link
                            className="underline"
                            to="/reports"
                        >
                            Open reports and exports
                        </Link>
                    </p>
                )}
            </CardContent>
        </Card>
    );
}
