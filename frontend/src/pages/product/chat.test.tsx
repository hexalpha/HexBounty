import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
const fake = vi.hoisted(() => ({ call: vi.fn() }));
vi.mock('./api', () => ({ API: '/api/v1/hex/workspace', api: fake.call, refreshHistory: vi.fn() }));
vi.mock('@/providers/user-provider', () => ({ useUser: () => ({ authInfo: { user: { id: 10 } } }) }));
import ChatPage from './chat';
const model = { contextWindow: 4096, default: true, id: 'heretic', name: 'Heretic', provider: 'Ollama', vision: false };
class Events {
    static instances: Events[] = [];
    onerror: (() => void) | null = null;
    onmessage: ((event: { data: string }) => void) | null = null;
    onopen: (() => void) | null = null;
    constructor() {
        Events.instances.push(this);
    }
    close() {}
}
beforeEach(() => {
    fake.call.mockReset();
    sessionStorage.clear();
    Events.instances = [];
    vi.stubGlobal('EventSource', Events);
    Element.prototype.scrollIntoView = vi.fn();
    fake.call.mockImplementation(async (path: string) =>
        path === '/chat/models'
            ? { models: [model] }
            : {
                  conversation: {
                      contextTokens: 4096,
                      id: 'c1',
                      maxTokens: 512,
                      model: 'heretic',
                      title: 'Saved conversation',
                  },
                  files: [],
                  messages: [],
              },
    );
});

function setup(path = '/chat') {
    render(
        <MemoryRouter initialEntries={[path]}>
            <Routes>
                <Route
                    element={<ChatPage />}
                    path="/chat/:chatId?"
                />
            </Routes>
        </MemoryRouter>,
    );
}

describe('Private Chat experience', () => {
    it('starts without assessment authorization or tool controls', async () => {
        setup();
        expect(screen.getByRole('heading', { name: 'What would you like to explore?' })).toBeInTheDocument();
        await waitFor(() =>
            expect(screen.getByRole('combobox', { name: 'Conversation model' })).toHaveValue('heretic'),
        );
        expect(screen.queryByRole('textbox', { name: 'Work target' })).not.toBeInTheDocument();
        expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
        expect(screen.getByText(/Text-only model/)).toBeInTheDocument();
    });
    it('keeps an unsent message when inference is unavailable', async () => {
        const user = userEvent.setup();
        fake.call.mockImplementation(async (path: string) => {
            if (path === '/chat/models') {
                return { models: [model] };
            }

            if (path.endsWith('/generate')) {
                throw Error('Local model unavailable');
            }

            return { conversation: { id: 'c1', model: 'heretic' }, files: [], messages: [] };
        });
        setup();
        await user.type(screen.getByRole('textbox', { name: 'Message HexBounty' }), 'Please retain this question');
        await user.click(screen.getByRole('button', { name: 'Send message' }));
        expect(await screen.findByRole('alert')).toHaveTextContent('Local model unavailable');
        expect(screen.getByRole('textbox', { name: 'Message HexBounty' })).toHaveValue('Please retain this question');
        const call = fake.call.mock.calls.find((c) => c[0].endsWith('/generate'));
        expect(JSON.parse(call?.[1].body).requestId).toMatch(/^[a-z0-9]{32}$/);
    });
    it('uses a larger bounded response budget for new chats', async () => {
        const user = userEvent.setup();
        fake.call.mockImplementation(async (path: string) => {
            if (path === '/chat/models') {
                return { models: [model] };
            }

            if (path === '/chat') {
                return { conversation: { id: 'c1', model: 'heretic' }, files: [], messages: [] };
            }

            if (path.endsWith('/generate')) {
                return { contextMessagesOmitted: 0 };
            }

            return { conversation: { contextTokens: 4096, id: 'c1', maxTokens: 2048, model: 'heretic' }, files: [], messages: [] };
        });
        setup();
        await user.type(screen.getByRole('textbox', { name: 'Message HexBounty' }), 'Give me a thorough answer');
        await user.click(screen.getByRole('button', { name: 'Send message' }));
        await waitFor(() => expect(fake.call.mock.calls.some((call) => call[0].endsWith('/generate'))).toBe(true));
        const call = fake.call.mock.calls.find((c) => c[0].endsWith('/generate'));
        expect(JSON.parse(call?.[1].body).maxTokens).toBe(2048);
    });
    it('renders persisted partial output and sends stop to the matching conversation', async () => {
        const user = userEvent.setup();
        fake.call.mockImplementation(async (path: string) =>
            path === '/chat/models'
                ? { models: [model] }
                : {
                      conversation: { contextTokens: 4096, id: 'c1', maxTokens: 512, model: 'heretic', title: 'Saved' },
                      files: [],
                      messages: [
                          {
                              content: 'Partial genuine stream',
                              createdAt: new Date(Date.now() - 65000).toISOString(),
                              id: 'm1',
                              role: 'assistant',
                              sequence: 1,
                              sources: [],
                              status: 'generating',
                          },
                      ],
                  },
        );
        setup('/chat/c1');
        await screen.findByText('Partial genuine stream');
        await waitFor(() => expect(screen.getByText(/Generating/).textContent).toMatch(/Generating · 6[5-9]s/));
        await user.click(screen.getByRole('button', { name: 'Stop generation' }));
        await waitFor(() => expect(fake.call).toHaveBeenCalledWith('/chat/c1/stop', { method: 'POST' }));
        expect(screen.getByText(/Generating/)).toBeInTheDocument();
    });
    it('blocks automatic remote Markdown image loading in model responses', async () => {
        fake.call.mockImplementation(async (path: string) =>
            path === '/chat/models'
                ? { models: [model] }
                : {
                      conversation: { contextTokens: 4096, id: 'c1', maxTokens: 512, model: 'heretic' },
                      files: [],
                      messages: [
                          {
                              content: '![tracking](https://example.test/private)',
                              id: 'm1',
                              role: 'assistant',
                              sequence: 1,
                              sources: [],
                              status: 'complete',
                          },
                      ],
                  },
        );
        setup('/chat/c1');
        await screen.findByText('[Image: tracking]');
        expect(document.querySelector('img[src="https://example.test/private"]')).toBeNull();
    });
});
