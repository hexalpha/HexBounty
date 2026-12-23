import { CircleDot, LogOut, Settings, ShieldCheck, UserRound } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';

import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { SidebarTrigger } from '@/components/ui/sidebar';
import { formatAccountProvider } from '@/lib/utils/format';
import { useUser } from '@/providers/user-provider';

import { api, type Model } from './api';

export default function ProductHeader() {
    const location = useLocation();
    const { authInfo, logout } = useUser();
    const [model, setModel] = useState('Model not checked');
    useEffect(() => {
        const handler = (event: Event) => setModel((event as CustomEvent<{ name: string }>).detail.name);
        window.addEventListener('hexbounty:model', handler);

        return () => window.removeEventListener('hexbounty:model', handler);
    }, []);
    const [kali, setKali] = useState('Not checked');
    useEffect(() => {
        const controller = new AbortController();
        void api<{ models: Model[] }>('/chat/models', {
            signal: controller.signal,
        })
            .then((r) =>
                setModel(
                    (r.models.find((m) => m.default) || r.models[0])?.name.split('/').at(-1) || 'Model unavailable',
                ),
            )
            .catch(() => {
                if (!controller.signal.aborted) {
                    setModel('Model unavailable');
                }
            });
        let checking = false;

        const checkKali = async () => {
            if (checking || controller.signal.aborted) {
                return;
            }

            checking = true;

            try {
                await api<Record<string, unknown>>('/kali/capabilities?limit=1', { signal: controller.signal });

                if (!controller.signal.aborted) {
                    setKali('Connected');
                }
            } catch {
                if (!controller.signal.aborted) {
                    setKali('Unavailable');
                }
            } finally {
                checking = false;
            }
        };

        void checkKali();
        const timer = window.setInterval(() => void checkKali(), 30000);
        window.addEventListener('focus', checkKali);

        return () => {
            controller.abort();
            window.clearInterval(timer);
            window.removeEventListener('focus', checkKali);
        };
    }, []);
    const mode =
        location.pathname === '/dashboard' ? 'Dashboard' : location.pathname.startsWith('/chat') ? 'Chat' : 'Work';

    return (
        <header className="hex-product-header flex h-16 shrink-0 items-center gap-3 border-b border-white/5 px-4 sm:px-7">
            <SidebarTrigger />
            <span className="text-sm font-medium">{mode}</span>
            <span className="h-4 border-l border-white/10" />
            <span
                className="min-w-0 truncate text-xs text-slate-400"
                title={model}
            >
                {model}
            </span>
            <div className="flex-1" />
            <span className="hidden items-center gap-1.5 text-[11px] text-slate-400 sm:flex">
                <CircleDot className={'size-3 ' + (kali === 'Connected' ? 'text-emerald-400' : 'text-amber-400')} />
                MCP / Kali · {kali}
            </span>
            <span
                className="hidden text-slate-600 lg:block"
                title="Chat and work records belong to your account"
            >
                <ShieldCheck className="size-4" />
            </span>
            <DropdownMenu>
                <DropdownMenuTrigger asChild>
                    <Button
                        aria-label="User profile"
                        className="rounded-full border border-white/10"
                        size="icon"
                        variant="ghost"
                    >
                        <UserRound className="size-4" />
                    </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                    <div className="px-2 py-2 text-xs text-slate-400">
                        {authInfo?.user?.name || 'Your account'}
                        <span className="mt-1 block text-[10px]">
                            {formatAccountProvider(authInfo?.user?.provider || '') ||
                                (authInfo?.user?.type === 'local' ? 'Local' : 'OAuth')}
                        </span>
                    </div>
                    <DropdownMenuItem asChild>
                        <Link
                            state={{ from: location.pathname }}
                            to="/settings/account"
                        >
                            <Settings className="size-4" />
                            Account settings
                        </Link>
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => logout()}>
                        <LogOut className="size-4" />
                        Log out
                    </DropdownMenuItem>
                </DropdownMenuContent>
            </DropdownMenu>
        </header>
    );
}
