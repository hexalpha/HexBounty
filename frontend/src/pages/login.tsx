import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';

import Logo from '@/components/icons/logo';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/spinner';
import LoginForm from '@/features/authentication/login-form';
import { BRANDING } from '@/lib/branding';
import { routes } from '@/lib/routes';
import { getSafeReturnUrl } from '@/lib/utils/auth';
import { useUser } from '@/providers/user-provider';

function Login() {
    const [searchParams] = useSearchParams();
    const location = useLocation();
    const navigate = useNavigate();
    const { authInfo, devAutoLogin, isLoading } = useUser();
    const authProviders = authInfo?.providers || [];
    const [autoLoginStatus, setAutoLoginStatus] = useState<'checking' | 'disabled' | 'failed'>('checking');
    const [retry, setRetry] = useState(0);
    const autoLoginAttempt = useRef<null | ReturnType<typeof devAutoLogin>>(null);

    const returnUrl = getSafeReturnUrl((location.state?.from as string) || searchParams.get('returnUrl'), routes.chat);
    const devReturnUrl = getSafeReturnUrl(
        (location.state?.from as string) || searchParams.get('returnUrl'),
        routes.chat,
    );

    useEffect(() => {
        if (isLoading) {
            return;
        }

        let active = true;
        autoLoginAttempt.current ??= devAutoLogin();

        autoLoginAttempt.current.then((result) => {
            if (!active) {
                return;
            }

            if (result === 'success') {
                navigate(devReturnUrl, { replace: true });

                return;
            }

            setAutoLoginStatus(result);
        });

        return () => {
            active = false;
        };
    }, [devAutoLogin, devReturnUrl, isLoading, navigate, retry]);

    return (
        <div className="bg-background flex min-h-dvh w-full items-center justify-center p-4 sm:p-8">
            <div className="border-border bg-card grid min-h-[min(720px,calc(100dvh-2rem))] w-full max-w-6xl overflow-hidden rounded-3xl border shadow-2xl lg:grid-cols-[0.9fr_1.1fr]">
                <div className="bg-sidebar relative hidden flex-col justify-between overflow-hidden p-10 lg:flex">
                    <div className="relative z-10 flex items-center gap-3">
                        <Logo className="text-primary size-10" />
                        <div>
                            <div className="text-lg font-semibold tracking-tight">{BRANDING.productName}</div>
                            <div className="text-muted-foreground text-xs">Security operations platform</div>
                        </div>
                    </div>
                    <div className="relative z-10 max-w-sm">
                        <p className="text-primary mb-4 font-mono text-xs tracking-[0.24em] uppercase">
                            Observe · Test · Secure
                        </p>
                        <h2 className="text-4xl leading-tight font-semibold tracking-tight">
                            Turn complex security work into clear, actionable intelligence.
                        </h2>
                        <p className="text-muted-foreground mt-5 text-sm leading-6">
                            Coordinate AI agents, authorized testing workflows, and evidence-backed reports from one
                            focused workspace.
                        </p>
                    </div>
                    <div className="text-muted-foreground relative z-10 flex items-center gap-2 font-mono text-xs">
                        <span className="size-2 rounded-full bg-emerald-400" />
                        Workspace access is protected
                    </div>
                    <div className="bg-primary/10 pointer-events-none absolute -right-24 -bottom-24 size-80 rounded-full blur-3xl" />
                    <div className="border-primary/20 pointer-events-none absolute top-1/2 left-1/2 size-96 -translate-x-1/2 -translate-y-1/2 rounded-full border" />
                </div>
                <div className="flex items-center justify-center px-5 py-12 sm:px-12">
                    {!isLoading && autoLoginStatus === 'disabled' ? (
                        <LoginForm
                            providers={authProviders}
                            returnUrl={returnUrl}
                        />
                    ) : autoLoginStatus === 'failed' ? (
                        <div
                            aria-live="polite"
                            className="max-w-sm text-center"
                        >
                            <p className="text-destructive mb-4 text-sm">
                                Development auto-login is enabled but unavailable. Check the local candidate account and
                                proxy configuration, then retry.
                            </p>
                            <Button
                                onClick={() => {
                                    setAutoLoginStatus('checking');
                                    autoLoginAttempt.current = null;
                                    setRetry((value) => value + 1);
                                }}
                            >
                                Retry development login
                            </Button>
                        </div>
                    ) : (
                        <Spinner
                            className="size-16"
                            variant="circle"
                        />
                    )}
                </div>
            </div>
        </div>
    );
}

export default Login;
