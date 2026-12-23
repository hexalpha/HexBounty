import { render, screen, waitFor } from '@testing-library/react';
import { StrictMode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { navigate, userApi } = vi.hoisted(() => ({
    navigate: vi.fn(),
    userApi: {
        authInfo: null as unknown,
        devAutoLogin: vi.fn(async () => 'disabled' as 'disabled' | 'failed' | 'success'),
        isLoading: false,
    },
}));

vi.mock('react-router-dom', () => ({
    useLocation: () => ({ pathname: '/login', state: null }),
    useNavigate: () => navigate,
    useSearchParams: () => [new URLSearchParams()],
}));
vi.mock('@/providers/user-provider', () => ({ useUser: () => userApi }));
vi.mock('@/features/authentication/login-form', () => ({
    default: () => <div data-slot="login-form">Username and password login</div>,
}));

import Login from './login';

beforeEach(() => {
    vi.clearAllMocks();
    userApi.authInfo = null;
    userApi.isLoading = false;
    userApi.devAutoLogin.mockResolvedValue('disabled');
});

describe('Login development auto-login gate', () => {
    it('navigates directly to Chat after a development session is established', async () => {
        userApi.devAutoLogin.mockResolvedValue('success');

        render(
            <StrictMode>
                <Login />
            </StrictMode>,
        );

        await waitFor(() => expect(navigate).toHaveBeenCalledWith('/chat', { replace: true }));
        expect(userApi.devAutoLogin).toHaveBeenCalledTimes(1);
        expect(screen.queryByText('Username and password login')).not.toBeInTheDocument();
    });

    it('restores the regular login form when the feature is disabled', async () => {
        render(<Login />);

        expect(await screen.findByText('Username and password login')).toBeInTheDocument();
    });

    it('does not expose the login form when an enabled development login fails', async () => {
        userApi.devAutoLogin.mockResolvedValue('failed');

        render(<Login />);

        expect(await screen.findByText(/Development auto-login is enabled but unavailable/)).toBeInTheDocument();
        expect(screen.queryByText('Username and password login')).not.toBeInTheDocument();
    });
});
