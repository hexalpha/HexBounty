import { StatusType, TerminalLogType } from '@/graphql/types';

import { expect, test } from '../../fixtures/test.ts';
import { expectCleanPage } from '../../helpers/errors.ts';
import { readTerminalBuffer } from '../../helpers/terminal.ts';
import { entity } from '../../mocks/cassette.ts';
import { flowQueryData, flowsCassette, makeFlow } from '../../mocks/cassettes/flows.ts';

const host = makeFlow('5', 'Authorized assessment preview');
host.terminals = host.terminals!.map((terminal) => ({ ...terminal, image: 'host-ssh', name: 'kali-host-session-5' }));
const initial = flowQueryData(host, [], []);
initial.tasks = [
    entity('Task', {
        createdAt: '2026-01-15T11:30:00Z',
        flowId: '5',
        id: '11',
        input: '',
        result: '',
        status: StatusType.Waiting,
        subtasks: [
            entity('Subtask', {
                createdAt: '2026-01-15T11:30:00Z',
                description: 'Review program rules',
                id: '21',
                result: '',
                status: StatusType.Waiting,
                taskId: '11',
                title: 'Confirm authorized scope',
                updatedAt: '2026-01-15T11:30:00Z',
            }),
        ],
        title: 'Assessment plan',
        updatedAt: '2026-01-15T11:30:00Z',
    }),
];
const output = (id: string, text: string) =>
    entity('TerminalLog', {
        createdAt: '2026-01-15T11:30:00Z',
        flowId: '5',
        id,
        subtaskId: '21',
        taskId: '11',
        terminal: '5',
        text,
        type: TerminalLogType.Stdout,
    });

test.describe('Kali host terminal presentation (mock backend)', () => {
    test.use({
        cassette: flowsCassette({
            queries: { flow: [{ data: initial, variables: { id: '5' } }] },
            rest: {
                'GET /api/v1/flows/5': [
                    { body: { data: { terminal_command_policy: 'unrestricted' }, status: 'success' } },
                ],
            },
            subscriptions: {
                terminalLogAdded: [
                    {
                        frames: [
                            {
                                payload: {
                                    data: {
                                        terminalLogAdded: output(
                                            '901',
                                            '\x1b[36m┌──(kali_hex㉿kali)-[~]\x1b[0m\r\n└─$ printf "LIVE_1\\n"\r\nLIVE_1\r\n',
                                        ),
                                    },
                                },
                                whenFlag: 'terminal-visible',
                            },
                            {
                                payload: { data: { terminalLogAdded: output('902', 'LIVE_2\r\n[exit code: 0]\r\n') } },
                                whenFlag: 'second-chunk',
                            },
                        ],
                        variables: { flowId: '5' },
                    },
                ],
            },
        }),
    });

    test('renders authentic ANSI output incrementally alongside real task states', async ({
        page,
        pageErrorLog,
        world,
    }, testInfo) => {
        await page.goto('/flows/5');
        await expect(page.getByRole('region', { name: 'Kali terminal session' })).toBeVisible();
        await expect(page.getByText('Unrestricted Kali Host Terminal')).toBeVisible();
        await expect(page.getByText('Waiting for command output…')).toBeVisible();
        world.raiseFlag('terminal-visible');
        await expect.poll(() => readTerminalBuffer(page)).toContain('LIVE_1');
        expect(await readTerminalBuffer(page)).not.toContain('LIVE_2');
        world.raiseFlag('second-chunk');
        await expect.poll(() => readTerminalBuffer(page)).toContain('LIVE_2');
        const buffer = await readTerminalBuffer(page);
        expect(buffer.match(/LIVE_2/g)).toHaveLength(1);
        expect(buffer).toContain('[exit code: 0]');
        expect(buffer).not.toContain('\x1b');
        await page.getByPlaceholder('Search terminal logs...').fill('LIVE_1');
        await expect(page.getByTitle('Next match')).toBeVisible();
        expect(await readTerminalBuffer(page)).toContain('LIVE_2');
        await page.getByRole('button', { name: 'Clear terminal search' }).click();
        await page.getByRole('button', { name: 'Increase terminal font size' }).click();
        await expect(page.getByText('14px', { exact: true })).toBeVisible();
        await page.getByRole('button', { exact: true, name: 'Following output' }).click();
        await expect(page.getByRole('button', { exact: true, name: 'Follow output' })).toHaveAttribute(
            'aria-pressed',
            'false',
        );
        await page.getByRole('button', { exact: true, name: 'Expand terminal' }).click();
        await expect(page.getByRole('button', { exact: true, name: 'Restore terminal size' })).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(page.getByRole('button', { exact: true, name: 'Expand terminal' })).toBeVisible();
        await page.getByText('Assessment activity · 0/1 steps finished').click();
        await expect(page.getByText('Confirm authorized scope')).toBeVisible();
        await expect(page.getByText('Host target:', { exact: false })).toHaveCount(0);
        await page.screenshot({ path: testInfo.outputPath('kali-terminal-desktop.png') });
        expectCleanPage(pageErrorLog);
    });
});
