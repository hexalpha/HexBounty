import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
const fake = vi.hoisted(() => ({ call: vi.fn(), navigate: vi.fn() }));
vi.mock('./api', () => ({ api: fake.call, refreshHistory: vi.fn() }));
vi.mock('react-router-dom', async (original) => ({
    ...(await original<typeof import('react-router-dom')>()),
    useNavigate: () => fake.navigate,
}));
import WorkPage from './work';
beforeEach(() => {
    fake.call.mockReset();
    fake.navigate.mockReset();
    fake.call.mockImplementation(async (path: string, init?: RequestInit) =>
        path === '/runs'
            ? init?.method === 'POST'
                ? { id: 'owned-task' }
                : { runs: [] }
            : path.startsWith('/kali/capabilities')
              ? { reviewedProfiles: ['identity', 'nmap-version'] }
              : {},
    );
});

function setup(entry = '/work') {
    render(
        <MemoryRouter initialEntries={[entry]}>
            <WorkPage />
        </MemoryRouter>,
    );
}

async function task(user: ReturnType<typeof userEvent.setup>, url = 'http://127.0.0.1:18772/') {
    await user.type(screen.getByLabelText('Work target'), url);
    await user.type(screen.getByLabelText('Work objective'), 'Inspect my owned application and retain evidence');
}

const advanced = async (user: ReturnType<typeof userEvent.setup>) =>
    user.click(screen.getByText('Permissions & advanced settings'));
const authorization = async (user: ReturnType<typeof userEvent.setup>) =>
    user.click(screen.getByLabelText('Authorization confirmation'));
describe('Conversational Work intake', () => {
    it('includes an available ZAP passive adapter in the explicitly authorized task', async () => {
        const original = fake.call.getMockImplementation()!;
        fake.call.mockImplementation((path: string, init?: RequestInit) => path.startsWith('/kali/capabilities') ? Promise.resolve({ reviewedProfiles: [], reconnaissanceRegistry: [{ toolId: 'lab_zap', availability: 'available' }] }) : original(path, init));
        setup();
        await screen.findAllByText(/ZAP passive response analysis/);
        const user = userEvent.setup();
        await task(user);
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const scope = JSON.parse(fake.call.mock.calls.find((c) => c[0].endsWith('/scope'))?.[1].body);
        expect(scope.methods).toContain('lab_zap');
        expect(scope.toolDefaults.lab_zap).toEqual({});
    });

    it('prefills recovery target and mode while requiring fresh authorization', async () => {
        setup('/work?target=localhost%3A18772%2Faccount&mode=ASSISTED');
        expect(screen.getByLabelText('Work target')).toHaveValue('localhost:18772/account');
        expect(screen.getByLabelText('Authorization confirmation')).not.toBeChecked();
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        const user = userEvent.setup();
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const run = JSON.parse(fake.call.mock.calls.find((c) => c[0] === '/runs' && c[1]?.method === 'POST')?.[1].body);
        const scope = JSON.parse(fake.call.mock.calls.find((c) => c[0].endsWith('/scope'))?.[1].body);
        expect(run.target).toBe('127.0.0.1');
        expect(run.autonomyMode).toBe('SEMI_AUTOMATIC');
        expect(scope.executionMode).toBe('ASSISTED');
        expect(scope.webConfig.url).toBe('http://127.0.0.1:18772/account');
        expect(scope.paths).toEqual(['/account']);
    });

    it('keeps advanced controls collapsed and disables Start until explicit authorization', async () => {
        const user = userEvent.setup();
        setup();
        expect(screen.getByRole('heading', { name: 'What should HexBounty work on?' })).toBeInTheDocument();
        expect(screen.getByLabelText('Testing intensity').closest('details')).not.toHaveAttribute('open');
        await task(user);
        expect(
            screen.getByText(
                'I confirm that I own this target or have explicit authorization to test the complete scope defined above.',
            ),
        ).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        expect(fake.call.mock.calls.filter((c) => c[1]?.method === 'POST')).toHaveLength(0);
    });
    it('automatically offers reviewed capabilities without manual tool choice', async () => {
        const user = userEvent.setup();
        setup();
        await task(user);
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const body = JSON.parse(fake.call.mock.calls.find((c) => c[0] === '/runs/owned-task/work/scope')?.[1].body);
        expect(body.methods).toEqual(['lab_web', 'lab_browser', 'lab_curl']);
        expect(body.toolDefaults.lab_cli).toBeUndefined();
        expect(body.executionMode).toBe('AUTONOMOUS');
        expect(body.expiresAt).toBeGreaterThan(Date.now() / 1000 + 1700);
        expect(body.maxOperations).toBe(12);
        expect(body.paths).toEqual(['/']);
        expect(body.webConfig.pathPrefixes).toEqual(['/']);
        expect(body.webConfig.maxPages).toBe(2);
        expect(
            JSON.parse(fake.call.mock.calls.find((c) => c[0] === '/runs' && c[1]?.method === 'POST')?.[1].body)
                .allowedAssets,
        ).toEqual(['127.0.0.1']);
        expect(body.webConfig.browser.aiActions).toBe(false);
        expect(
            fake.call.mock.calls.some(
                (c) => c[0] === '/runs/owned-task/work/agent' && JSON.parse(c[1].body).action === 'start',
            ),
        ).toBe(true);
    });
    it('keeps root paths exact and passes the operator page budget', async () => {
        const user = userEvent.setup();
        setup();
        await task(user);
        await user.selectOptions(screen.getByLabelText('Maximum pages'), '1');
        expect(screen.getByLabelText('Maximum pages')).toHaveValue('1');
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const body = JSON.parse(fake.call.mock.calls.find((c) => c[0].endsWith('/scope'))?.[1].body);
        expect(body.paths).toEqual(['/']);
        expect(body.webConfig.pathPrefixes).toEqual(['/']);
        expect(body.webConfig.maxPages).toBe(1);
    });
    it('requires the target URL path in the operator-defined path scope', async () => {
        const user = userEvent.setup();
        setup();
        await task(user, 'http://127.0.0.1:18772/account');
        await user.clear(screen.getByLabelText('In-scope web paths'));
        await user.type(screen.getByLabelText('In-scope web paths'), '/api/');
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        await authorization(user);
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        expect(fake.call.mock.calls.filter((c) => c[1]?.method === 'POST')).toHaveLength(0);
    });
    it('persists operator exclusions and rules and requires reauthorization after a scope edit', async () => {
        const user = userEvent.setup();
        setup();
        await task(user);
        await authorization(user);
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeEnabled();
        await user.clear(screen.getByLabelText('Excluded assets'));
        await user.type(screen.getByLabelText('Excluded assets'), 'vendor.example.test');
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        await advanced(user);
        await user.type(screen.getByLabelText('Rules of engagement'), 'No state-changing requests.');
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const run = JSON.parse(fake.call.mock.calls.find((c) => c[0] === '/runs' && c[1]?.method === 'POST')?.[1].body);
        expect(run.allowedAssets).toEqual(['127.0.0.1']);
        expect(run.excludedAssets).toEqual(['vendor.example.test']);
        expect(run.notes).toContain('No state-changing requests.');
    });
    it('keeps mode and intensity independent and preserves setup failures', async () => {
        const user = userEvent.setup();
        fake.call.mockImplementation(async (path: string, init?: RequestInit) => {
            if (path === '/runs') {
                return init?.method === 'POST' ? { id: 'owned-task' } : { runs: [] };
            }

            if (path.endsWith('/scope')) {
                throw Error('Scope unavailable');
            }

            return {};
        });
        setup();
        await task(user);
        await advanced(user);
        await user.click(screen.getByRole('radio', { name: 'Manual' }));
        await user.selectOptions(screen.getByLabelText('Testing intensity'), 'HIGH');
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() =>
            expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task', {
                state: { setupError: 'Scope unavailable' },
            }),
        );
        const body = JSON.parse(
            fake.call.mock.calls.find((c) => c[0] === '/runs' && c[1]?.method === 'POST')?.[1].body,
        );
        expect(body.autonomyMode).toBe('MANUAL');
        expect(body.work.intensity).toBe('HIGH');
    });
    it('rejects aggressive remote work before creating any run', async () => {
        const user = userEvent.setup();
        setup();
        await task(user, 'https://example.test');
        await advanced(user);
        await user.selectOptions(screen.getByLabelText('Testing intensity'), 'AGGRESSIVE');
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        expect(await screen.findByRole('alert')).toHaveTextContent('isolated loopback');
        expect(fake.call.mock.calls.filter((c) => c[1]?.method === 'POST')).toHaveLength(0);
    });
    it('prepares a separately approved capability without planning or granting it', async () => {
        const user = userEvent.setup();
        setup();
        await task(user);
        await advanced(user);
        await user.selectOptions(screen.getByLabelText('Target type'), 'LAB');
        await user.selectOptions(screen.getByLabelText('Testing intensity'), 'HIGH');
        await user.click(screen.getByLabelText(/Include the separately approved/));
        await authorization(user);
        await user.click(screen.getByRole('button', { name: 'Start Task' }));
        await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
        const scope = JSON.parse(fake.call.mock.calls.find((c) => c[0].endsWith('/scope'))?.[1].body);
        expect(scope.methods).toContain('lab_privileged');
        expect(scope.toolDefaults.lab_privileged).toEqual({});
        expect(JSON.parse(fake.call.mock.calls.find((c) => c[0].endsWith('/work/agent'))?.[1].body).action).toBe(
            'prepare',
        );
        expect(fake.call.mock.calls.some((c) => c[0].includes('/lab/plan'))).toBe(false);
    });
    it('rejects embedded credentials without server-side creation', async () => {
        const user = userEvent.setup();
        setup();
        await task(user, 'http://name:fixture@127.0.0.1/');
        await authorization(user);
        expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
        expect(fake.call.mock.calls.filter((c) => c[1]?.method === 'POST')).toHaveLength(0);
    });
});

it.each([
    ['Manual', 'MANUAL'],
    ['Semi-auto', 'ASSISTED'],
    ['Fully auto', 'AUTONOMOUS'],
])('starts a target-only task in %s mode after authorization', async (label, executionMode) => {
    const user = userEvent.setup();
    setup();
    await user.type(screen.getByLabelText('Work target'), 'https://owned.example.test/');
    await user.click(screen.getByRole('radio', { name: label }));
    expect(screen.getByRole('radio', { name: label }).closest('details')).toBeNull();
    expect(screen.getByLabelText('In-scope assets').closest('details')).not.toHaveAttribute('open');
    expect(screen.getByRole('button', { name: 'Start Task' })).toBeDisabled();
    await authorization(user);
    await user.click(screen.getByRole('button', { name: 'Start Task' }));
    await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
    const scope = JSON.parse(fake.call.mock.calls.find((call) => call[0].endsWith('/scope'))![1].body);
    expect(scope.executionMode).toBe(executionMode);
    expect(scope.webConfig.objective).toContain('Assess the authorized website');
    expect(scope.targetDomain).toBe('owned.example.test');
    expect(scope.paths).toEqual(['/']);
    expect(fake.call.mock.calls.some((call) => call[0].endsWith('/agent') && JSON.parse(call[1].body).action === 'start')).toBe(true);
});

it.each(['http://owned.example.test/', 'https://owned.example.test/'])('offers protocol-compatible Kali tools for %s', async (target) => {
    const previous = fake.call.getMockImplementation()!;
    fake.call.mockImplementation(async (path: string, init?: RequestInit) => path.startsWith('/kali/capabilities') ? {
        reviewedProfiles: ['identity'],
        reconnaissanceRegistry: [
            ...['lab_nmap','lab_naabu','lab_httpx','lab_whatweb','lab_ffuf','lab_feroxbuster'].map((toolId) => ({ toolId, availability: 'available' })),
            { name: 'nuclei', toolId: null, installed: true, availability: 'installed_inventory_only' },
        ],
    } : previous(path,init));
    const user = userEvent.setup();setup();
    await user.type(screen.getByLabelText('Work target'), target);
    if (target.startsWith('http:')) {
        await advanced(user);
        await user.clear(screen.getByLabelText('In-scope web paths'));
        await user.type(screen.getByLabelText('In-scope web paths'), '/\n/api');
    }
    if (!(screen.getByLabelText('Kali assessment tools') as HTMLInputElement).checked) await user.click(screen.getByLabelText('Kali assessment tools'));
    await authorization(user);
    await user.click(screen.getByRole('button', {name:'Start Task'}));
    await waitFor(() => expect(fake.navigate).toHaveBeenCalledWith('/work/owned-task'));
    const scope=JSON.parse(fake.call.mock.calls.find((call) => call[0].endsWith('/scope'))![1].body);
    expect(scope.methods).toContain('lab_nmap');expect(scope.methods).toContain('lab_naabu');
    expect(scope.toolDefaults.lab_naabu.ports).toEqual([target.startsWith('https:') ? 443 : 80]);
    expect(scope.maxOperations).toBe(12);
    if(target.startsWith('https:')) {
        expect(scope.methods).toContain('lab_openssl');
        expect(scope.methods).not.toContain('lab_httpx');expect(scope.methods).not.toContain('lab_nuclei');
    } else {
        expect(scope.methods).toContain('lab_httpx');expect(scope.methods).toContain('lab_whatweb');expect(scope.methods).toContain('lab_nuclei');
        expect(scope.methods).toContain('lab_ffuf');expect(scope.methods).toContain('lab_feroxbuster');
    }
});
