import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({
    approveRun: vi.fn(),
    assessmentCommandPreview: vi.fn(
        (_runId: string, tool: string, target: string, scheme: 'http' | 'https', port?: number) =>
            Promise.resolve({
                approved: false,
                preview: {
                    arguments:
                        tool === 'curl'
                            ? ['curl', '--cacert', '/fixture/ca.crt', `https://${target}:${port}/`]
                            : ['uname', 'whoami'].includes(tool)
                              ? [tool]
                              : [tool, target],
                    command:
                        tool === 'curl'
                            ? `curl --cacert /fixture/ca.crt https://${target}:${port}/`
                            : ['uname', 'whoami'].includes(tool)
                              ? tool
                              : `${tool} ${target}`,
                    executionLocation: 'application-container',
                    fingerprint: `${tool}-${target}-${scheme}-${port || 'default'}`,
                    path: '',
                    ports: port ? [port] : [],
                    readOnly: true,
                    requiresApproval: tool === 'httpx' || tool === 'whatweb' || tool === 'nuclei',
                    scheme,
                    target,
                    tool,
                },
            }),
    ),
    cancelRun: vi.fn(),
    createAssessment: vi.fn(),
    executeRun: vi.fn(),
    getRun: vi.fn(),
    listEvents: vi.fn(),
    listFindings: vi.fn(),
    listWorkflowTasks: vi.fn(),
    openRunStream: vi.fn(),
    proposeRun: vi.fn(),
}));
vi.mock('./hexbounty-api', () => api);
vi.mock('./lab-panel', () => ({ default: () => null }));
vi.mock('./workspace-ui', () => ({
    PhaseBadge: () => <span />,
    SafetyNotice: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
    WorkspacePage: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}));
import RunDetail from './run-detail';

it('proposes once, requires approval, executes typed args, and renders actual event output', async () => {
    const user = userEvent.setup();
    api.getRun.mockResolvedValue({
        allowedAssets: ['localhost'],
        authorizationConfirmed: true,
        id: 'run1',
        mode: 'read-only',
        program: 'Local',
        status: 'queued',
        target: 'localhost',
    });
    api.listEvents.mockResolvedValue({
        events: [
            { createdAt: new Date().toISOString(), message: 'Completed', sequence: 1, severity: 'INFO', stdout: 'hex' },
        ],
    });
    api.openRunStream.mockReturnValue({ close: vi.fn() });
    api.listFindings.mockResolvedValue({ findings: [] });
    api.listWorkflowTasks.mockResolvedValue({ tasks: [] });
    api.proposeRun.mockResolvedValue({
        commandPreview: 'whoami',
        proposal: { target: 'localhost', tool: 'whoami' },
        requiresApproval: true,
    });
    api.approveRun.mockResolvedValue({ approved: true });
    api.executeRun.mockResolvedValue({ commandPreview: 'whoami', executionStarted: true });
    render(
        <MemoryRouter initialEntries={['/runs/run1']}>
            <Routes>
                <Route
                    element={<RunDetail />}
                    path="/runs/:runId"
                />
            </Routes>
        </MemoryRouter>,
    );
    expect(await screen.findByText('curl --cacert /fixture/ca.crt https://localhost:8543/')).toBeInTheDocument();
    await screen.findByText('Run approved tool');
    expect(screen.getByText('Run approved tool')).toBeDisabled();
    await user.click(screen.getByText('Propose one tool'));
    await screen.findByText('Proposed: whoami');
    expect(api.proposeRun).toHaveBeenCalledTimes(1);
    expect(api.executeRun).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByText('Record operator approval')).toBeEnabled());
    await user.click(screen.getByText('Record operator approval'));
    await waitFor(() => expect(screen.getByText('Run approved tool')).toBeEnabled());
    expect(api.approveRun).toHaveBeenCalledWith(
        'run1',
        expect.objectContaining({ command: 'whoami', fingerprint: 'whoami-localhost-https-default' }),
    );
    await user.click(screen.getByText('Run approved tool'));
    expect(api.executeRun).toHaveBeenCalledWith(
        'run1',
        expect.objectContaining({ ports: [], scheme: 'https', target: 'localhost', tool: 'whoami' }),
    );
    expect(screen.getByText(/1 \[INFO\] Completed/)).toHaveTextContent('hex');
    await waitFor(() => expect(screen.getByText('Run approved tool')).toBeDisabled());
});

it('refreshes tasks and findings after queueing and stops polling after completion', async () => {
    const user = userEvent.setup();
    api.getRun.mockResolvedValue({
        allowedAssets: ['localhost'],
        authorizationConfirmed: true,
        id: 'run1',
        mode: 'read-only',
        program: 'Local',
        status: 'queued',
        target: 'localhost',
    });
    api.listEvents.mockResolvedValue({ events: [] });
    api.openRunStream.mockReturnValue({ close: vi.fn() });
    let taskPollsAfterQueue = 0;
    api.listWorkflowTasks.mockImplementation(() => {
        if (api.createAssessment.mock.calls.length === 0) {
            return Promise.resolve({ tasks: [] });
        }

        taskPollsAfterQueue += 1;

        return Promise.resolve({
            tasks: [
                {
                    id: 'task-1',
                    status: taskPollsAfterQueue === 1 ? 'queued' : 'complete',
                    tool: 'httpx',
                },
            ],
        });
    });
    api.listFindings.mockImplementation(() =>
        Promise.resolve(
            api.createAssessment.mock.calls.length > 0 && taskPollsAfterQueue > 1
                ? {
                      findings: [
                          {
                              detectionType: 'Informational health check',
                              evidenceId: 7,
                              id: 'finding-1',
                              reproductionNotes: 'Observed from scanner output.',
                              severity: 'info',
                              tool: 'nuclei',
                              verificationStatus: 'indicator',
                          },
                      ],
                  }
                : { findings: [] },
        ),
    );
    let finishQueue!: (result: { jobId: string; taskIds: string[] }) => void;
    api.createAssessment.mockImplementation(
        () =>
            new Promise((resolve) => {
                finishQueue = resolve;
            }),
    );

    render(
        <MemoryRouter initialEntries={['/runs/run1']}>
            <Routes>
                <Route
                    element={<RunDetail />}
                    path="/runs/:runId"
                />
            </Routes>
        </MemoryRouter>,
    );

    const approvals = await screen.findAllByText('Approve exact command');
    await waitFor(() => {
        expect(approvals.every((button) => !button.hasAttribute('disabled'))).toBe(true);
    });

    for (const approval of approvals) {
        await user.click(approval);
    }

    const initialTaskReads = api.listWorkflowTasks.mock.calls.length;
    const queueButton = screen.getByText('Run web assessment');
    await user.click(queueButton);

    await waitFor(() => expect(api.createAssessment).toHaveBeenCalledTimes(1));
    expect(queueButton).toBeDisabled();
    await user.click(queueButton);
    expect(api.createAssessment).toHaveBeenCalledTimes(1);
    finishQueue({ jobId: 'job-1', taskIds: ['task-1'] });
    await waitFor(() => expect(screen.getByText('queued')).toBeInTheDocument());
    expect(api.listWorkflowTasks).toHaveBeenCalledTimes(initialTaskReads + 1);
    expect(api.listFindings).toHaveBeenCalledTimes(initialTaskReads + 1);

    await waitFor(
        () => {
            expect(screen.getByText('complete')).toBeInTheDocument();
            expect(screen.getByText('Informational health check')).toBeInTheDocument();
        },
        { timeout: 3000 },
    );
    const taskFetchCount = api.listWorkflowTasks.mock.calls.length;
    await new Promise((resolve) => window.setTimeout(resolve, 1200));
    expect(api.listWorkflowTasks).toHaveBeenCalledTimes(taskFetchCount);
});

it('restores persisted backend command approvals after remount', async () => {
    api.getRun.mockResolvedValue({
        allowedAssets: ['localhost'],
        authorizationConfirmed: true,
        id: 'run1',
        mode: 'read-only',
        program: 'Local',
        status: 'queued',
        target: 'localhost',
    });
    api.listEvents.mockResolvedValue({ events: [] });
    api.listFindings.mockResolvedValue({ findings: [] });
    api.listWorkflowTasks.mockResolvedValue({ tasks: [] });
    api.openRunStream.mockReturnValue({ close: vi.fn() });
    api.assessmentCommandPreview.mockImplementation(
        (_runId: string, tool: string, target: string, scheme: 'http' | 'https', port?: number) =>
            Promise.resolve({
                approved: true,
                preview: {
                    arguments: [tool, target],
                    command: `${tool} --fixture ${target}`,
                    executionLocation: 'application-container',
                    fingerprint: `${tool}-persisted`,
                    path: '',
                    ports: port ? [port] : [],
                    readOnly: true,
                    requiresApproval: true,
                    scheme,
                    target,
                    tool,
                },
            }),
    );

    const renderRun = () =>
        render(
            <MemoryRouter initialEntries={['/runs/run1']}>
                <Routes>
                    <Route
                        element={<RunDetail />}
                        path="/runs/:runId"
                    />
                </Routes>
            </MemoryRouter>,
        );
    const firstMount = renderRun();
    expect(await screen.findAllByText('Approved')).toHaveLength(3);
    expect(screen.getByText('httpx --fixture localhost')).toBeInTheDocument();
    firstMount.unmount();

    renderRun();
    expect(await screen.findAllByText('Approved')).toHaveLength(3);
    expect(screen.getByText('nuclei --fixture localhost')).toBeInTheDocument();
});

it('shows persisted Kali host output, exit status, duration and evidence', async () => {
    api.getRun.mockResolvedValue({
        allowedAssets: ['localhost'],
        authorizationConfirmed: true,
        id: 'run1',
        mode: 'read-only',
        program: 'Local',
        status: 'complete',
        target: 'localhost',
    });
    api.listEvents.mockResolvedValue({ events: [] });
    api.listFindings.mockResolvedValue({ findings: [] });
    api.openRunStream.mockReturnValue({ close: vi.fn() });
    api.listWorkflowTasks.mockResolvedValue({
        tasks: [
            {
                durationMs: 12,
                evidence: [
                    {
                        data: { executionLocation: 'kali-host', output: 'uid=1000(hex)' },
                        target: 'localhost',
                        tool: 'kali_id',
                    },
                ],
                exitCode: 0,
                id: 'host-task',
                runId: 'run1',
                status: 'complete',
                stdout: 'uid=1000(hex)',
                target: 'localhost',
                tool: 'kali_id',
            },
        ],
    });
    render(
        <MemoryRouter initialEntries={['/runs/run1']}>
            <Routes>
                <Route
                    element={<RunDetail />}
                    path="/runs/:runId"
                />
            </Routes>
        </MemoryRouter>,
    );
    expect(await screen.findByText('uid=1000(hex)')).toBeInTheDocument();
    expect(screen.getByText(/Kali host · Exit 0 · 12 ms/)).toBeInTheDocument();
    expect(screen.getByText(/"executionLocation": "kali-host"/)).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Kali host id' })).toBeInTheDocument();
    expect(screen.getByText(/Run status: complete/)).toBeInTheDocument();
});
