import { ClipboardCheck, FilePlus2, LockKeyhole, ShieldCheck } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { routes } from '@/lib/routes';

import { createRun, request, splitScope } from './hexbounty-api';
import { SafetyNotice, WorkspacePage } from './workspace-ui';

export default function NewHexBountyRun() {
    const navigate = useNavigate();
    const [program, setProgram] = useState('');
    const [target, setTarget] = useState('');
    const [allowedAssets, setAllowedAssets] = useState('');
    const [excludedAssets, setExcludedAssets] = useState('');
    const [notes, setNotes] = useState('');
    const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
    const [error, setError] = useState('');
    const [saving, setSaving] = useState(false);
    const [executionMode, setExecutionMode] = useState('MANUAL');
    const [ports, setPorts] = useState('80,443');
    const [paths, setPaths] = useState('/');
    const [methods, setMethods] = useState(['lab_curl', 'lab_openssl']);
    const [maxOperations, setMaxOperations] = useState(8);
    const [expiry, setExpiry] = useState('');
    const [createdId, setCreatedId] = useState('');

    const submit = async (event: FormEvent<HTMLFormElement>) => {
        event.preventDefault();
        setSaving(true);
        setError('');

        if (!authorizationConfirmed) {
            setError('Confirm that you are authorized to assess the listed target and scope.');
            setSaving(false);

            return;
        }

        try {
            const allowed = splitScope(allowedAssets);
            const permittedPorts = ports.split(',').map((value) => Number(value.trim()));

            if (
                !permittedPorts.length ||
                permittedPorts.length > 8 ||
                permittedPorts.some((value) => !Number.isInteger(value) || value < 1 || value > 65535) ||
                !methods.length
            ) {
                throw new Error('Choose one to eight valid ports and at least one supported method.');
            }

            const run = createdId
                ? { id: createdId }
                : await createRun({
                      allowedAssets: splitScope(allowedAssets),
                      authorizationConfirmed,
                      excludedAssets: splitScope(excludedAssets),
                      notes,
                      program,
                      target,
                  });
            setCreatedId(run.id);
            const literal = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(target);
            const local = literal && target.startsWith('127.');

            if (!allowed.includes(target)) {
                throw new Error(
                    'Include the exact primary target in allowed assets. The saved intake remains available.',
                );
            }

            const scope = {
                executionMode,
                expiresAt: expiry ? new Date(expiry).getTime() / 1000 : undefined,
                initialAuthorization: true,
                maxOperations,
                methods,
                paths: splitScope(paths),
                platform: local ? 'LOCAL_LAB' : 'OWNED_REMOTE_LAB',
                ports: permittedPorts,
                targetDomain: literal ? '' : target,
                targetIp: literal ? target : '',
                toolDefaults: {
                    lab_curl: {
                        port: permittedPorts.includes(80) ? 80 : permittedPorts[0],
                        scheme: permittedPorts.includes(80) ? 'http' : permittedPorts[0] === 443 ? 'https' : 'http',
                    },
                    lab_openssl: { port: permittedPorts.includes(443) ? 443 : permittedPorts[0] },
                },
            };
            scope.toolDefaults = Object.fromEntries(
                Object.entries(scope.toolDefaults).filter(([tool]) => methods.includes(tool)),
            ) as typeof scope.toolDefaults;
            await request(`/runs/${run.id}/lab/scope`, { body: JSON.stringify(scope), method: 'POST' });

            if (executionMode !== 'MANUAL') {
                await request(`/runs/${run.id}/lab/plan`, {
                    body: JSON.stringify({
                        maxTasks: Math.min(4, maxOperations),
                        mode: 'semi-automatic',
                        objective:
                            notes || 'Inspect approved HTTP and TLS services and report evidence-backed observations.',
                    }),
                    method: 'POST',
                });
            }

            navigate(routes.hexbounty.run(run.id));
        } catch (reason: unknown) {
            setError(reason instanceof Error ? reason.message : 'Could not persist the scoped intake');
        } finally {
            setSaving(false);
        }
    };

    return (
        <WorkspacePage
            description="Capture and persist the authorization boundary before any job is queued."
            eyebrow="Authorized intake"
            icon={<FilePlus2 className="size-6" />}
            title="New assessment run"
        >
            <Button asChild>
                <Link to="/new-website">New website assessment from a URL</Link>
            </Button>
            <SafetyNotice>
                Server-side validation requires a primary target and at least one allowed asset. New runs are always
                bounded by your exact scope. Autonomous mode starts supported non-destructive actions after this initial
                authorization; assisted mode awaits initial plan approval.
            </SafetyNotice>
            {error && (
                <p className="text-destructive text-sm">
                    {error}
                    {createdId && (
                        <a
                            className="ml-2 underline"
                            href={routes.hexbounty.run(createdId)}
                        >
                            Open saved intake and review scope
                        </a>
                    )}
                </p>
            )}
            <form
                className="grid gap-6 xl:grid-cols-[minmax(0,1.4fr)_minmax(320px,0.8fr)]"
                onSubmit={submit}
            >
                <Card>
                    <CardHeader>
                        <CardTitle>Scope manifest</CardTitle>
                        <CardDescription>
                            Exact targets, exclusions, permitted methods and limits are enforced by the backend and host
                            agent.
                        </CardDescription>
                    </CardHeader>
                    <CardContent className="grid gap-5">
                        <div className="grid gap-2">
                            <Label htmlFor="program">Program name</Label>
                            <Input
                                id="program"
                                onChange={(event) => setProgram(event.target.value)}
                                placeholder="Example bug bounty"
                                required
                                value={program}
                            />
                        </div>
                        <div className="grid gap-2">
                            <Label htmlFor="target">Primary target</Label>
                            <Input
                                id="target"
                                onChange={(event) => setTarget(event.target.value)}
                                placeholder="app.example.test"
                                required
                                value={target}
                            />
                        </div>
                        <div className="grid gap-2">
                            <Label htmlFor="allowed-assets">Allowed assets</Label>
                            <Textarea
                                id="allowed-assets"
                                onChange={(event) => setAllowedAssets(event.target.value)}
                                placeholder="One hostname, URL, CIDR, or asset rule per line"
                                required
                                value={allowedAssets}
                            />
                        </div>
                        <div className="grid gap-2">
                            <Label htmlFor="excluded-assets">Excluded assets</Label>
                            <Textarea
                                id="excluded-assets"
                                onChange={(event) => setExcludedAssets(event.target.value)}
                                placeholder="Production, admin, or third-party assets"
                                value={excludedAssets}
                            />
                        </div>
                        <label>
                            Operating mode
                            <select
                                aria-label="Operating mode"
                                className="bg-background block w-full rounded border p-2"
                                onChange={(e) => setExecutionMode(e.target.value)}
                                value={executionMode}
                            >
                                <option value="MANUAL">Manual — choose and launch actions</option>
                                <option value="ASSISTED">Assisted — approve the initial AI plan</option>
                                <option value="AUTONOMOUS">Autonomous — execute within this authorized scope</option>
                            </select>
                        </label>
                        <label>
                            Permitted ports
                            <Input
                                aria-label="Permitted ports"
                                onChange={(e) => setPorts(e.target.value)}
                                required
                                value={ports}
                            />
                        </label>
                        <label>
                            Permitted paths
                            <Textarea
                                aria-label="Permitted paths"
                                onChange={(e) => setPaths(e.target.value)}
                                required
                                value={paths}
                            />
                        </label>
                        <fieldset className="space-y-2">
                            <legend>Permitted methods</legend>
                            {[
                                'lab_curl',
                                'lab_openssl',
                                'lab_httpx',
                                'lab_nmap',
                                'lab_nuclei',
                                'lab_dig',
                                'lab_whois',
                            ].map((method) => (
                                <label
                                    className="mr-4 inline-flex gap-2"
                                    key={method}
                                >
                                    <input
                                        checked={methods.includes(method)}
                                        onChange={(e) =>
                                            setMethods((current) =>
                                                e.target.checked
                                                    ? [...current, method]
                                                    : current.filter((item) => item !== method),
                                            )
                                        }
                                        type="checkbox"
                                    />
                                    {method.replace('lab_', '')}
                                </label>
                            ))}
                        </fieldset>
                        <label>
                            Maximum operations
                            <Input
                                aria-label="Maximum operations"
                                max={16}
                                min={1}
                                onChange={(e) => setMaxOperations(Number(e.target.value))}
                                type="number"
                                value={maxOperations}
                            />
                        </label>
                        <label>
                            Optional expiry (defaults to one hour)
                            <Input
                                aria-label="Optional expiry"
                                onChange={(e) => setExpiry(e.target.value)}
                                type="datetime-local"
                                value={expiry}
                            />
                        </label>
                        <div className="grid gap-2">
                            <Label htmlFor="notes">Assessment objective and authorization notes</Label>
                            <Textarea
                                id="notes"
                                onChange={(event) => setNotes(event.target.value)}
                                placeholder="Ticket, program rules, contact, and time window"
                                value={notes}
                            />
                        </div>
                        <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/[0.04] p-4">
                            <p className="text-sm font-medium">Assessment protocol</p>
                            <p className="text-muted-foreground mt-2 text-xs leading-5">
                                Supported non-destructive adapters record timestamps, rate limits, request counts and
                                evidence paths. Findings are reported only after repeatable manual verification.
                            </p>
                            <ul className="text-muted-foreground mt-3 grid gap-1 text-xs leading-5">
                                <li>• Scope: target, allowed assets and exclusions are persisted server-side.</li>
                                <li>
                                    • Manual launches selected actions; assisted approves one initial plan; autonomous
                                    runs within this scope.
                                </li>
                                <li>
                                    • Authentication, intrusive checks, exploitation and data access require approval.
                                </li>
                                <li>• Tool installation requires official source, version, checksum and approval.</li>
                            </ul>
                        </div>
                        <label className="flex items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/[0.04] p-4 text-sm">
                            <Checkbox
                                checked={authorizationConfirmed}
                                id="authorization-confirmed"
                                onCheckedChange={(checked) => setAuthorizationConfirmed(checked === true)}
                            />
                            <span>
                                I confirm that I am authorized to assess the listed target and allowed assets, and I
                                authorize the selected operating mode, methods, limits and applicable provider
                                requirements.
                            </span>
                        </label>
                        <Button
                            className="w-fit"
                            disabled={saving}
                            type="submit"
                        >
                            <ClipboardCheck /> {saving ? 'Saving…' : 'Create scoped run'}
                        </Button>
                    </CardContent>
                </Card>
                <Card className="h-fit border-emerald-500/20 bg-emerald-500/[0.03]">
                    <CardHeader>
                        <CardTitle className="flex items-center gap-2">
                            <ShieldCheck className="size-4 text-emerald-300" /> Guardrails
                        </CardTitle>
                    </CardHeader>
                    <CardContent className="text-muted-foreground space-y-4 text-sm leading-6">
                        <p>
                            <LockKeyhole className="mr-2 inline size-4 text-emerald-300" />
                            Supported non-destructive adapters enforce the selected operating mode.
                        </p>
                        <p>
                            Initial authorization binds the exact target, methods and limits. Assisted mode waits for
                            initial plan approval; autonomous mode starts within that scope.
                        </p>
                    </CardContent>
                </Card>
            </form>
        </WorkspacePage>
    );
}
