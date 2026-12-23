import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { createFlow } = vi.hoisted(() => ({ createFlow: vi.fn() }));

vi.mock('@/components/layouts/app/app-header', () => {
    const Pass = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>;

    return { AppHeader: Pass, AppHeaderContent: Pass, AppHeaderTitle: Pass };
});

vi.mock('@/providers/flows-provider', () => ({
    useFlows: () => ({ createFlow, createFlowWithAssistant: vi.fn() }),
}));

vi.mock('@/providers/providers-provider', () => ({
    useProviders: () => ({
        providers: [{ name: 'openai', type: 'openai' }],
        selectedProvider: { name: 'openai', type: 'openai' },
        setSelectedProvider: vi.fn(),
    }),
}));

vi.mock('@/providers/system-settings-provider', () => ({
    useSystemSettings: () => ({ settings: { assistantUseAgents: false } }),
}));

vi.mock('@/providers/templates-provider', () => ({
    useTemplates: () => ({ templates: [] }),
}));

vi.mock('@/providers/resources-provider', () => ({
    useResources: () => ({ resources: [] }),
}));

vi.mock('@/features/resources/use-resources-upload', () => ({
    useResourcesUpload: () => ({ isUploading: false, uploadFiles: vi.fn() }),
}));

const { default: NewFlow } = await import('./new-flow');

const renderPage = () =>
    render(
        <MemoryRouter initialEntries={['/flows/new']}>
            <Routes>
                <Route
                    element={<NewFlow />}
                    path="/flows/new"
                />
                <Route
                    element={<p>flow page</p>}
                    path="/flows/:flowId"
                />
            </Routes>
        </MemoryRouter>,
    );

beforeEach(() => {
    createFlow.mockReset();
});

describe('NewFlow', () => {
    it('blocks an incomplete assessment brief without submitting or losing the message', async () => {
        const user = userEvent.setup({ delay: null });
        renderPage();
        await user.click(screen.getByRole('checkbox', { name: 'Prepare a step-by-step assessment plan' }));
        await user.click(screen.getByPlaceholderText(/Describe what you would like/));
        await user.paste('Review my approved scope');
        await user.click(screen.getByRole('button', { name: 'Submit' }));
        expect(await screen.findByRole('alert')).toHaveTextContent('Enter a full HTTP or HTTPS target URL.');
        expect(createFlow).not.toHaveBeenCalled();
        expect(screen.getByPlaceholderText(/Describe what you would like/)).toHaveValue('Review my approved scope');
    });

    it('submits a scoped planning brief through the existing provider without replacing operator context', async () => {
        const user = userEvent.setup({ delay: null });
        createFlow.mockResolvedValue(null);
        renderPage();
        await user.click(screen.getByRole('checkbox', { name: 'Prepare a step-by-step assessment plan' }));
        await user.click(screen.getByLabelText('Target URL'));
        await user.paste('https://app.example.test');
        await user.click(screen.getByLabelText('Allowed assets and program rules'));
        await user.paste('app.example.test only');
        await user.click(screen.getByLabelText('Excluded assets'));
        await user.paste('/admin');
        await user.click(screen.getByRole('checkbox', { name: 'I am authorized to assess the listed assets.' }));
        await user.click(screen.getByPlaceholderText(/Describe what you would like/));
        await user.paste('Preserve this operator context');
        await user.click(screen.getByRole('button', { name: 'Submit' }));
        await waitFor(() => expect(createFlow).toHaveBeenCalledOnce());
        expect(createFlow.mock.calls[0]?.[0]).toMatchObject({
            providerName: 'openai',
            resourceIds: [],
            useAgents: false,
        });
        const message = createFlow.mock.calls[0]?.[0].message as string;
        expect(message).toContain('Start with planning only.');
        expect(message).toContain('app.example.test only');
        expect(message).toContain('/admin');
        expect(message).toMatch(/Preserve this operator context$/);
    });

    it('keeps the typed text when the flow is not created', async () => {
        const user = userEvent.setup({ delay: null });
        createFlow.mockResolvedValue(null);

        renderPage();

        await user.type(screen.getByRole('textbox'), 'scan 10.0.0.5');
        await user.click(screen.getByRole('button', { name: 'Submit' }));

        await waitFor(() => expect(createFlow).toHaveBeenCalledOnce());
        await waitFor(() => expect(screen.getByRole('textbox')).not.toBeDisabled());
        expect(screen.getByRole('textbox')).toHaveValue('scan 10.0.0.5');
    });

    it('opens the created flow', async () => {
        const user = userEvent.setup({ delay: null });
        createFlow.mockResolvedValue('42');

        renderPage();

        await user.type(screen.getByRole('textbox'), 'scan 10.0.0.5');
        await user.click(screen.getByRole('button', { name: 'Submit' }));

        expect(await screen.findByText('flow page')).toBeInTheDocument();
    });
});
