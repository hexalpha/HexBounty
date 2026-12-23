import {
    FileText,
    LayoutDashboard,
    MessageSquare,
    MoreHorizontal,
    Plus,
    Search,
    Settings,
    Shield,
    Wrench,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';

import Logo from '@/components/icons/logo';
import { VersionPanel } from '@/components/shared/version-panel';
import { Button } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Sidebar, SidebarContent, SidebarFooter, SidebarHeader, useSidebar } from '@/components/ui/sidebar';
import { type ApiRun } from '@/pages/hexbounty/hexbounty-api';
import { api, type Chat, refreshHistory } from '@/pages/product/api';

export function MainSidebar() {
    const location = useLocation();
    const navigate = useNavigate();
    const { isMobile, setOpenMobile } = useSidebar();
    const [chats, setChats] = useState<Chat[]>([]);
    const [runs, setRuns] = useState<ApiRun[]>([]);
    const [query, setQuery] = useState('');
    const [error, setError] = useState('');
    const [renaming, setRenaming] = useState('');
    const [title, setTitle] = useState('');
    const chatMode = location.pathname.startsWith('/chat');
    useEffect(() => {
        const controller = new AbortController();
        let sequence = 0;

        const refresh = async () => {
            const current = ++sequence;

            try {
                const [a, b] = await Promise.all([
                    api<{ conversations: Chat[] }>(`/chat?q=${encodeURIComponent(query)}`, {
                        signal: controller.signal,
                    }),
                    api<{ runs: ApiRun[] }>('/runs', {
                        signal: controller.signal,
                    }),
                ]);

                if (!controller.signal.aborted && sequence === current) {
                    setChats(a.conversations);
                    setRuns(b.runs);
                    setError('');
                }
            } catch {
                if (!controller.signal.aborted && sequence === current) {
                    setChats([]);
                    setRuns([]);
                    setError('History unavailable. Retry by searching.');
                }
            }
        };

        const timer = window.setTimeout(() => void refresh(), 180);
        const handler = () => void refresh();
        window.addEventListener('hexbounty:history', handler);

        return () => {
            controller.abort();
            window.clearTimeout(timer);
            window.removeEventListener('hexbounty:history', handler);
        };
    }, [query]);

    const close = () => {
        if (isMobile) {
            setOpenMobile(false);
        }
    };

    const matching = runs
        .filter((run) => `${run.program} ${run.target}`.toLowerCase().includes(query.toLowerCase()))
        .slice(0, 40);

    const rename = async (id: string) => {
        if (!title.trim()) {
            return;
        }

        try {
            await api(`/chat/${id}`, {
                body: JSON.stringify({ title }),
                method: 'PATCH',
            });
            setRenaming('');
            refreshHistory();
        } catch (reason) {
            setError((reason as Error).message);
        }
    };

    return (
        <Sidebar
            className="hex-sidebar border-r border-white/5"
            collapsible="offcanvas"
        >
            <SidebarHeader className="gap-5 p-5">
                <Link
                    aria-label="HexBounty home"
                    className="flex items-center gap-2.5"
                    onClick={close}
                    to="/chat"
                >
                    <Logo className="size-8 text-red-500" />
                    <span className="text-lg font-semibold tracking-tight">
                        HexBounty<span className="ml-1 text-red-500">.</span>
                    </span>
                </Link>
                <Link
                    className={
                        'hex-history flex items-center gap-2 ' + (location.pathname === '/dashboard' ? 'active' : '')
                    }
                    onClick={close}
                    to="/dashboard"
                >
                    <LayoutDashboard className="size-4" /> Dashboard
                </Link>
                <nav
                    aria-label="Primary modes"
                    className="hex-mode-switch grid grid-cols-2 gap-1 rounded-xl bg-black/30 p-1"
                >
                    <Link
                        className={chatMode ? 'hex-mode active' : 'hex-mode'}
                        onClick={close}
                        to="/chat"
                    >
                        <MessageSquare className="size-4" />
                        Chat
                    </Link>
                    <Link
                        className={!chatMode ? 'hex-mode active' : 'hex-mode'}
                        onClick={close}
                        to="/work"
                    >
                        <Shield className="size-4" />
                        Work
                    </Link>
                </nav>
                <div className="flex gap-2">
                    <Button
                        asChild
                        className="min-w-0 flex-1 justify-start gap-1.5 border-white/10 bg-white/[.02] px-2 text-xs"
                        variant="outline"
                    >
                        <Link
                            onClick={close}
                            to="/chat"
                        >
                            <Plus className="size-3.5" />
                            New Chat
                        </Link>
                    </Button>
                    <Button
                        asChild
                        className="min-w-0 flex-1 justify-start gap-1.5 border-white/10 bg-white/[.02] px-2 text-xs"
                        variant="outline"
                    >
                        <Link
                            onClick={close}
                            to="/work"
                        >
                            <Plus className="size-3.5" />
                            New Work
                        </Link>
                    </Button>
                </div>
                <div className="relative">
                    <Search className="absolute top-2.5 left-3 size-3.5 text-slate-500" />
                    <Input
                        aria-label="Search history"
                        className="h-9 border-white/5 bg-black/15 pl-9 text-xs"
                        onChange={(event) => setQuery(event.target.value)}
                        placeholder="Search conversations & work"
                        value={query}
                    />
                </div>
            </SidebarHeader>
            <SidebarContent className="px-3 pb-4">
                {error && (
                    <p
                        className="px-2 text-xs text-red-300"
                        role="alert"
                    >
                        {error}
                    </p>
                )}
                <section className="mt-2">
                    <h2 className="px-3 py-2 text-[10px] font-semibold tracking-[.18em] text-slate-500 uppercase">
                        Conversations
                    </h2>
                    {!chats.length && (
                        <p className="px-3 py-3 text-xs text-slate-600">
                            {query ? 'No matching conversations' : 'Start a conversation'}
                        </p>
                    )}
                    {chats.map((chat) => (
                        <div
                            className="group flex items-center gap-1"
                            key={chat.id}
                        >
                            {renaming === chat.id ? (
                                <form
                                    className="flex-1"
                                    onSubmit={(e) => {
                                        e.preventDefault();
                                        void rename(chat.id);
                                    }}
                                >
                                    <Input
                                        aria-label="Conversation title"
                                        autoFocus
                                        maxLength={160}
                                        onChange={(e) => setTitle(e.target.value)}
                                        onKeyDown={(e) => {
                                            if (e.key === 'Escape') {
                                                setRenaming('');
                                            }
                                        }}
                                        value={title}
                                    />
                                    <Button
                                        className="mt-1"
                                        size="sm"
                                        type="submit"
                                    >
                                        Save title
                                    </Button>
                                </form>
                            ) : (
                                <Link
                                    className={
                                        'hex-history flex min-w-0 flex-1 items-center gap-2 ' +
                                        (location.pathname === `/chat/${chat.id}` ? 'active' : '')
                                    }
                                    onClick={close}
                                    to={`/chat/${chat.id}`}
                                >
                                    <MessageSquare className="size-3.5 shrink-0" />
                                    <span className="truncate">{chat.title}</span>
                                </Link>
                            )}
                            <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                    <Button
                                        aria-label={`Actions for ${chat.title}`}
                                        className="size-7"
                                        size="icon"
                                        variant="ghost"
                                    >
                                        <MoreHorizontal className="size-3.5" />
                                    </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent>
                                    <DropdownMenuItem
                                        onClick={() => {
                                            setRenaming(chat.id);
                                            setTitle(chat.title);
                                        }}
                                    >
                                        Rename conversation
                                    </DropdownMenuItem>
                                    <DropdownMenuItem
                                        onClick={() =>
                                            void api(`/chat/${chat.id}`, {
                                                method: 'DELETE',
                                            })
                                                .then(() => {
                                                    refreshHistory();

                                                    if (location.pathname === `/chat/${chat.id}`) {
                                                        navigate('/chat');
                                                    }
                                                })
                                                .catch((reason) => setError(reason.message))
                                        }
                                    >
                                        Delete conversation
                                    </DropdownMenuItem>
                                </DropdownMenuContent>
                            </DropdownMenu>
                        </div>
                    ))}
                </section>
                <section className="mt-5">
                    <h2 className="px-3 py-2 text-[10px] font-semibold tracking-[.18em] text-slate-500 uppercase">
                        Work history
                    </h2>
                    {!matching.length && (
                        <p className="px-3 py-3 text-xs text-slate-600">
                            {query ? 'No matching work' : 'Your assessments appear here'}
                        </p>
                    )}
                    {matching.map((run) => (
                        <Link
                            className={
                                'hex-history flex items-center gap-2 ' +
                                (location.pathname.endsWith(run.id) ? 'active' : '')
                            }
                            key={run.id}
                            onClick={close}
                            to={`/work/${run.id}`}
                        >
                            <Shield className="size-3.5 shrink-0" />
                            <span className="min-w-0 flex-1 truncate">{run.program}</span>
                            <span
                                className={
                                    'size-1.5 shrink-0 rounded-full ' +
                                    (run.status === 'complete' ? 'bg-emerald-500' : 'bg-slate-600')
                                }
                                title={run.status}
                            />
                        </Link>
                    ))}
                </section>
            </SidebarContent>
            <SidebarFooter className="gap-1 border-t border-white/5 p-3">
                <Link
                    className="hex-history flex items-center gap-2"
                    onClick={close}
                    to="/reports"
                >
                    <FileText className="size-4" />
                    Saved reports
                </Link>
                <details className="text-xs text-slate-400">
                    <summary className="hex-history flex cursor-pointer items-center gap-2">
                        <Wrench className="size-4" />
                        Advanced tools & diagnostics
                    </summary>
                    <div className="ml-6 grid gap-2 py-3">
                        <VersionPanel
                            icon={<Logo className="size-4" />}
                            title="HexBounty"
                        />
                        {[
                            ['Tool registry', '/tools'],
                            ['Model settings', '/models'],
                            ['Evidence & artifacts', '/artifacts'],
                            ['Assessment workspace', '/workspace'],
                            ['Advanced website setup', '/new-website'],
                            ['Legacy flows', '/flows'],
                            ['Knowledge', '/knowledges'],
                        ].map(([label, url]) => (
                            <Link
                                className="hover:text-red-300"
                                key={url}
                                onClick={close}
                                to={url!}
                            >
                                {label}
                            </Link>
                        ))}
                    </div>
                </details>
                <Link
                    className="hex-history flex items-center gap-2"
                    onClick={close}
                    state={{ from: location.pathname }}
                    to="/settings/account"
                >
                    <Settings className="size-4" />
                    Settings
                </Link>
            </SidebarFooter>
        </Sidebar>
    );
}
