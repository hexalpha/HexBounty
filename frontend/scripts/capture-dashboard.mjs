import { chromium } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';

const base = process.env.HEXB_PREVIEW_URL || 'http://127.0.0.1:8181';
const authBase = process.env.HEXB_PREVIEW_AUTH_URL || 'http://127.0.0.1:8548';
const output = path.resolve('../docs/screenshots');
await mkdir(output, { recursive: true });
const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH || '/usr/bin/chromium',
    headless: true,
});

try {
    const record = process.env.HEXB_RECORD_TOUR === '1';
    const context = await browser.newContext({
        viewport: { height: 1000, width: 1440 },
        ...(record
            ? { recordVideo: { dir: '/tmp/hexbounty-tour-recording', size: { height: 1000, width: 1440 } } }
            : {}),
    });
    const login = await context.request.post(authBase + '/api/v1/auth/dev-auto-login', {
        data: {},
        headers: { Origin: authBase, 'Sec-Fetch-Site': 'same-origin' },
    });

    if (!login.ok()) {throw new Error('A local development login is required for this preview.');}

    const page = await context.newPage();
    const video = page.video();
    await page.route('**/api/v1/hex/workspace/**', async (route) => {
        const url = new URL(route.request().url());
        let data = {};

        if (url.pathname.endsWith('/chat'))
            {data = {
                conversations: [
                    { id: 'sample-chat-1', title: 'Review security posture', updatedAt: '2026-12-22T12:00:00Z' },
                    { id: 'sample-chat-2', title: 'Summarize audit findings', updatedAt: '2026-12-21T12:00:00Z' },
                ],
            };}

        if (url.pathname.endsWith('/runs'))
            {data = {
                runs: [
                    { id: 'sample-work-1', program: 'Application security review', status: 'complete' },
                    { id: 'sample-work-2', program: 'API configuration audit', status: 'running' },
                ],
            };}

        if (url.pathname.endsWith('/chat/models'))
            {data = {
                models: [{ default: true, id: 'local', name: 'Local model', provider: 'custom', streaming: true }],
            };}

        await route.fulfill({ json: { data } });
    });
    await page.routeWebSocket('**/api/v1/graphql*', (socket) => {
        socket.onMessage((message) => {
            const data = JSON.parse(String(message));

            if (data.type === 'connection_init') {socket.send(JSON.stringify({ type: 'connection_ack' }));}

            if (data.type === 'ping') {socket.send(JSON.stringify({ type: 'pong' }));}
        });
    });
    await page.route('**/api/v1/graphql*', async (route) => {
        const body = route.request().postDataJSON() || {};
        const name = body.operationName;
        const flow = (id, title, status, minutes) => ({
            __typename: 'Flow',
            createdAt: new Date(Date.now() - (minutes + 30) * 60000).toISOString(),
            id,
            provider: { __typename: 'Provider', name: 'Local model', type: 'custom' },
            status,
            terminals: [],
            title,
            updatedAt: new Date(Date.now() - minutes * 60000).toISOString(),
            userId: 'sample',
        });
        const data =
            name === 'flows'
                ? {
                      flows: [
                          flow('101', 'Application security review', 'running', 4),
                          flow('102', 'API configuration audit', 'finished', 28),
                          flow('103', 'Dependency review', 'finished', 110),
                          flow('104', 'Session configuration review', 'finished', 1500),
                          flow('105', 'Service inventory review', 'finished', 3000),
                          flow('106', 'Access control review', 'finished', 4400),
                          flow('107', 'Application baseline', 'finished', 5900),
                          flow('108', 'Endpoint review', 'waiting', 7300),
                          flow('109', 'Reporting review', 'finished', 8700),
                          flow('110', 'Initial assessment', 'finished', 10000),
                      ],
                  }
                : name === 'flowsStatsTotal'
                  ? {
                        flowsStatsTotal: {
                            __typename: 'FlowsStats',
                            totalAssistantsCount: 4,
                            totalFlowsCount: 10,
                            totalSubtasksCount: 12,
                            totalTasksCount: 18,
                        },
                    }
                  : name === 'toolcallsStatsTotal'
                    ? {
                          toolcallsStatsTotal: {
                              __typename: 'ToolcallsStats',
                              totalCount: 24,
                              totalDurationSeconds: 60,
                          },
                      }
                    : {};
        await route.fulfill({ json: { data } });
    });
    await page.route('**/api/v1/providers/', (route) =>
        route.fulfill({
            json: { data: [{ default_model: 'Local model', name: 'custom' }] },
        }),
    );
    await page.goto(base + '/dashboard');
    await page.getByRole('heading', { name: 'HexBounty command center' }).waitFor();
    await page.getByText('Application security review').first().waitFor();
    await page.waitForTimeout(1500);
    await page.screenshot({ path: path.join(output, 'dashboard.png') });

    if (record) {
        await page.getByRole('region', { name: 'Workflow charts' }).scrollIntoViewIfNeeded();
        await page.waitForTimeout(2500);
    }

    await page.goto(base + '/chat');
    await page.getByRole('textbox', { name: 'Message HexBounty' }).waitFor();
    await page.screenshot({ path: path.join(output, 'chat.png') });

    if (record) {await page.waitForTimeout(2500);}

    await page.goto(base + '/work');
    await page.getByRole('button', { exact: true, name: 'Start Task' }).waitFor();
    await page.screenshot({ path: path.join(output, 'work.png') });

    if (record) {await page.waitForTimeout(2500);}

    await context.close();

    if (video) {await video.saveAs(path.join(output, 'dashboard-tour.webm'));}
} finally {
    await browser.close();
}
