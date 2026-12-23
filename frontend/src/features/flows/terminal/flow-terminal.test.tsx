import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { TaskFragmentFragment } from '@/graphql/types';

import { StatusType } from '@/graphql/types';

const flowState = vi.hoisted(() => ({
    current: {
        flowData: {
            flow: {
                terminals: [{ connected: true, image: 'host-ssh', name: 'host-session-11' }],
            },
            tasks: [] as TaskFragmentFragment[],
            terminalLogs: [
                {
                    createdAt: '2026-10-28T15:00:00Z',
                    id: '1',
                    subtaskId: null,
                    taskId: null,
                    text: 'LIVE_STDOUT_CHUNK',
                    type: 'stdout',
                },
                {
                    createdAt: '2026-10-28T15:00:01Z',
                    id: '2',
                    subtaskId: null,
                    taskId: null,
                    text: 'LIVE_STDERR_CHUNK',
                    type: 'stderr',
                },
                {
                    createdAt: '2026-10-28T15:00:02Z',
                    id: '3',
                    subtaskId: null,
                    taskId: null,
                    text: '[exit code: 7]',
                    type: 'stdout',
                },
            ],
        },
        flowId: '11',
    },
}));

vi.mock('@/providers/flow-provider', () => ({
    useFlow: () => flowState.current,
}));

vi.mock('@/components/shared/terminal', () => ({
    default: ({ logs }: { logs: string[] }) => (
        <div data-slot="terminal-output">
            {logs.map((log) => (
                <div key={log}>{log}</div>
            ))}
        </div>
    ),
}));

vi.mock('../flow-tasks-dropdown', () => ({
    default: () => <div data-slot="flow-tasks-dropdown" />,
}));

import FlowTerminal from './flow-terminal';

describe('FlowTerminal host sessions', () => {
    beforeEach(() => {
        flowState.current.flowData.tasks = [];
        vi.stubGlobal(
            'fetch',
            vi.fn().mockResolvedValue({
                json: async () => ({ data: { terminal_command_policy: 'exact' } }),
                ok: true,
            }),
        );
    });

    afterEach(() => vi.unstubAllGlobals());

    it('shows unrestricted warning only from the authorized server policy', async () => {
        vi.mocked(fetch).mockResolvedValue({
            json: async () => ({ data: { terminal_command_policy: 'unrestricted' } }),
            ok: true,
        } as Response);
        render(<FlowTerminal />);
        expect(await screen.findByText('Unrestricted Kali Host Terminal')).toBeInTheDocument();
        expect(fetch).toHaveBeenCalledWith('/api/v1/flows/11', expect.objectContaining({ credentials: 'same-origin' }));
    });

    it('does not advertise unrestricted mode on denied policy lookup', async () => {
        vi.mocked(fetch).mockResolvedValue({ ok: false } as Response);
        render(<FlowTerminal />);
        expect(screen.queryByText('Unrestricted Kali Host Terminal')).not.toBeInTheDocument();
    });
    it('shows the Kali Host Terminal badge and host session metadata', () => {
        render(<FlowTerminal />);

        expect(screen.getByText('Kali Host Terminal')).toBeInTheDocument();
        expect(screen.getByText('Connected')).toBeInTheDocument();
        expect(screen.getByText('host-session-11 · Flow 11')).toBeInTheDocument();
        expect(screen.getByText('Persistent shell · live PTY output')).toBeInTheDocument();
        expect(screen.getByLabelText('Command policy: exact')).toBeInTheDocument();
        expect(screen.queryByText(/Host target:|Docker target:|\/home\/kali_hex · zsh/)).not.toBeInTheDocument();
    });

    it('renders live stdout, stderr, and exit-code chunks', () => {
        render(<FlowTerminal />);

        const output = within(screen.getByTestId('terminal-output'));
        expect(output.getByText('LIVE_STDOUT_CHUNK')).toBeInTheDocument();
        expect(output.getByText('LIVE_STDERR_CHUNK')).toBeInTheDocument();
        expect(output.getByText('[exit code: 7]')).toBeInTheDocument();
        expect(screen.getAllByText('2026-10-28T15:00:02.000Z').length).toBeGreaterThan(0);
    });

    it('searches the host buffer without removing non-matching PTY chunks', async () => {
        render(<FlowTerminal />);
        fireEvent.change(screen.getByPlaceholderText('Search terminal logs...'), { target: { value: 'STDOUT' } });
        await waitFor(() => expect(screen.getByTitle('Next match')).toBeInTheDocument());
        expect(within(screen.getByTestId('terminal-output')).getByText('LIVE_STDERR_CHUNK')).toBeInTheDocument();
        expect(screen.queryByTestId('flow-tasks-dropdown')).not.toBeInTheDocument();
    });

    it('renders reconnect state without presenting a Docker terminal', () => {
        const terminal = flowState.current.flowData.flow.terminals[0]!;
        terminal.connected = false;

        const { rerender } = render(<FlowTerminal />);

        expect(screen.getByText('Disconnected')).toBeInTheDocument();
        expect(screen.queryByText(/alpine|Docker Terminal/i)).not.toBeInTheDocument();

        terminal.connected = true;
        rerender(<FlowTerminal />);
        expect(screen.getByText('Connected')).toBeInTheDocument();
    });

    it('shows backend step states without counting failures as successful work', () => {
        flowState.current.flowData.tasks = [
            {
                createdAt: '',
                flowId: '11',
                id: '1',
                input: '',
                result: '',
                status: StatusType.Running,
                subtasks: [
                    {
                        createdAt: '',
                        description: '',
                        id: '1',
                        result: '',
                        status: StatusType.Finished,
                        taskId: '1',
                        title: 'Scope check',
                        updatedAt: '',
                    },
                    {
                        createdAt: '',
                        description: '',
                        id: '2',
                        result: '',
                        status: StatusType.Failed,
                        taskId: '1',
                        title: 'Dependency check',
                        updatedAt: '',
                    },
                    {
                        createdAt: '',
                        description: '',
                        id: '3',
                        result: '',
                        status: StatusType.Waiting,
                        taskId: '1',
                        title: 'Human approval',
                        updatedAt: '',
                    },
                ],
                title: 'Authorized assessment',
                updatedAt: '',
            },
        ];
        const { rerender } = render(<FlowTerminal />);
        expect(screen.getByText('Assessment activity · 1/3 steps finished')).toBeInTheDocument();
        expect(screen.getByText('failed')).toBeInTheDocument();
        expect(screen.getByText('Human approval')).toBeInTheDocument();
        flowState.current.flowData.tasks = [
            {
                ...flowState.current.flowData.tasks[0]!,
                subtasks: [{ ...flowState.current.flowData.tasks[0]!.subtasks![0]!, status: StatusType.Running }],
            },
        ];
        rerender(<FlowTerminal />);
        expect(screen.getByText('Assessment activity · 0/1 steps finished')).toBeInTheDocument();
    });
});
