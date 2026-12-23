import type { ReactNode } from 'react';

import { Avatar, AvatarFallback } from '@radix-ui/react-avatar';
import { Bell, ChevronDown, CircleAlert, CircleCheck, CircleOff, LogOut, UserRound } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';

import { Breadcrumb, BreadcrumbItem, BreadcrumbList, BreadcrumbPage } from '@/components/ui/breadcrumb';
import { Button, type ButtonProps } from '@/components/ui/button';
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Separator } from '@/components/ui/separator';
import { SidebarTrigger } from '@/components/ui/sidebar';
import { Spinner } from '@/components/ui/spinner';
import { BRANDING } from '@/lib/branding';
import { routes } from '@/lib/routes';
import { cn } from '@/lib/utils';
import { useUser } from '@/providers/user-provider';

interface AppHeaderActionProps extends Omit<ButtonProps, 'children'> {
    endIcon?: ReactNode;
    icon: ReactNode;
    label: ReactNode;
    loading?: boolean;
}

export function AppHeader({ children, className }: { children: ReactNode; className?: string }) {
    return (
        <header
            className={cn(
                'sticky top-0 z-20 flex h-14 w-full shrink-0 items-center gap-2 border-b border-red-500/15 bg-[#090b11]/90 backdrop-blur-xl transition-[width,height] ease-linear',
                className,
            )}
        >
            {children}
            <div className="hidden flex-1 items-center justify-end gap-3 xl:flex">
                <AppHeaderStatus />
                <AppHeaderAccount />
            </div>
            <div className="flex items-center gap-2 xl:hidden">
                <AppHeaderAccount />
            </div>
        </header>
    );
}

export function AppHeaderAction({
    'aria-label': ariaLabel,
    className,
    disabled,
    endIcon,
    icon,
    label,
    loading = false,
    size = 'sm',
    ...props
}: AppHeaderActionProps) {
    const accessibleLabel = ariaLabel ?? (typeof label === 'string' ? label : undefined);

    return (
        <Button
            aria-label={accessibleLabel}
            className={cn('w-8 px-0 md:w-auto md:px-3', className)}
            disabled={disabled || loading}
            size={size}
            {...props}
        >
            {loading ? <Spinner variant="circle" /> : icon}
            <span className="hidden md:inline">{label}</span>
            {endIcon ? <span className="hidden md:inline-flex">{endIcon}</span> : null}
        </Button>
    );
}

export function AppHeaderActions({ children, className }: { children?: ReactNode; className?: string }) {
    return <div className={cn('flex shrink-0 items-center gap-2 px-4', className)}>{children}</div>;
}

export function AppHeaderContent({ children, className }: { children: ReactNode; className?: string }) {
    return (
        <div className={cn('flex min-w-0 flex-1 items-center gap-2 px-4', className)}>
            <SidebarTrigger className="-ml-1 shrink-0" />
            <Separator
                className="h-4 shrink-0"
                orientation="vertical"
            />
            {children}
        </div>
    );
}

export function AppHeaderTitle({
    children,
    className,
    icon,
}: {
    children: ReactNode;
    className?: string;
    icon?: ReactNode;
}) {
    return (
        <Breadcrumb className={cn('min-w-0 flex-1', className)}>
            <BreadcrumbList className="min-w-0 flex-nowrap">
                <BreadcrumbItem className="min-w-0 gap-2">
                    {icon}
                    <BreadcrumbPage className="min-w-0 truncate">{children}</BreadcrumbPage>
                </BreadcrumbItem>
            </BreadcrumbList>
        </Breadcrumb>
    );
}

function AppHeaderAccount() {
    const location = useLocation();
    const { authInfo, logout } = useUser();
    const user = authInfo?.user;
    const displayName = user?.name || user?.mail || 'Account';
    const initial = displayName.charAt(0).toUpperCase();

    return (
        <DropdownMenu>
            <DropdownMenuTrigger asChild>
                <button
                    aria-label={`Account: ${displayName}`}
                    className="hover:bg-accent mr-2 flex h-8 items-center gap-2 rounded-md px-1.5 transition-colors"
                    type="button"
                >
                    <Avatar className="bg-primary/15 text-primary flex size-7 items-center justify-center rounded-md text-xs font-semibold">
                        <AvatarFallback>{initial}</AvatarFallback>
                    </Avatar>
                    <span className="hidden max-w-28 truncate text-xs font-medium 2xl:inline">{displayName}</span>
                    <ChevronDown className="text-muted-foreground hidden size-3.5 2xl:block" />
                </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
                align="end"
                className="min-w-52"
            >
                <DropdownMenuLabel className="font-normal">
                    <div className="flex items-center gap-2">
                        <UserRound className="text-primary size-4" />
                        <div className="min-w-0">
                            <div className="truncate font-medium">{displayName}</div>
                            <div className="text-muted-foreground truncate text-xs">{user?.mail}</div>
                        </div>
                    </div>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem asChild>
                    <Link
                        state={{ from: location.pathname }}
                        to={routes.settings.account}
                    >
                        <UserRound />
                        Account settings
                    </Link>
                </DropdownMenuItem>
                <DropdownMenuItem asChild>
                    <a
                        href={BRANDING.companyProfileUrl}
                        rel="noopener noreferrer"
                        target="_blank"
                    >
                        Developer profile
                    </a>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => logout()}>
                    <LogOut />
                    Log out
                </DropdownMenuItem>
            </DropdownMenuContent>
        </DropdownMenu>
    );
}

function AppHeaderStatus() {
    const [backendConnected, setBackendConnected] = useState(true);

    useEffect(() => {
        const markDown = () => setBackendConnected(false);
        const markUp = () => setBackendConnected(true);

        window.addEventListener('ws:disconnected', markDown);
        window.addEventListener('ws:connected', markUp);

        return () => {
            window.removeEventListener('ws:disconnected', markDown);
            window.removeEventListener('ws:connected', markUp);
        };
    }, []);

    return (
        <div className="hidden shrink-0 items-center gap-3 pr-2 text-xs xl:flex">
            <div className="flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-2.5 py-1.5">
                <div
                    className="flex items-center gap-1.5 text-emerald-300"
                    title="Live backend event connection"
                >
                    {backendConnected ? (
                        <CircleCheck className="size-3.5" />
                    ) : (
                        <CircleOff className="size-3.5 text-amber-400" />
                    )}
                    <span>{backendConnected ? 'Backend online' : 'Reconnecting'}</span>
                </div>
            </div>
            <div className="flex items-center gap-2 rounded-full border border-amber-500/20 bg-amber-500/10 px-2.5 py-1.5 text-amber-200">
                <div
                    className="flex items-center gap-1.5"
                    title={`${BRANDING.productName} model health is not exposed to the browser`}
                >
                    <CircleAlert className="size-3.5" />
                    <span>LLM status</span>
                </div>
            </div>
            <button
                aria-label="Notifications"
                className="rounded-md border border-red-500/15 bg-red-500/5 p-1.5 text-slate-200 transition-colors hover:border-red-500/30 hover:bg-red-500/10 hover:text-white"
                title="Notifications"
                type="button"
            >
                <Bell className="size-4" />
            </button>
        </div>
    );
}
