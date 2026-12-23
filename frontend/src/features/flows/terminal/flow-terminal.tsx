import { zodResolver } from '@hookform/resolvers/zod';
import '@xterm/xterm/css/xterm.css';
import {
    ArrowDownToLine,
    ChevronDown,
    ChevronUp,
    ListFilter,
    Maximize2,
    Minimize2,
    Minus,
    Plus,
    Search,
    TerminalSquare,
    X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useForm } from 'react-hook-form';
import { useDebouncedCallback } from 'use-debounce';
import { z } from 'zod';

import Terminal from '@/components/shared/terminal';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';
import { Form, FormControl, FormField } from '@/components/ui/form';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group';
import { cn } from '@/lib/utils';
import { useFlow } from '@/providers/flow-provider';

import FlowTasksDropdown from '../flow-tasks-dropdown';
import TerminalActivity from './terminal-activity';
import TerminalLiveEvents from './terminal-live-events';

const searchFormSchema = z.object({
    filter: z
        .object({
            subtaskIds: z.array(z.string()),
            taskIds: z.array(z.string()),
        })
        .optional(),
    search: z.string(),
});

function FlowTerminal() {
    const { flowData, flowId } = useFlow();

    const [selectedHostId, setSelectedHostId] = useState('');
    const hostTerminals = useMemo(
        () => flowData?.flow?.terminals?.filter((terminal) => terminal.image === 'host-ssh') ?? [],
        [flowData?.flow?.terminals],
    );
    const hostTerminal = useMemo(
        () => hostTerminals.find((terminal) => terminal.id === selectedHostId) ?? hostTerminals[0],
        [hostTerminals, selectedHostId],
    );
    const terminalLogs = useMemo(() => {
        const logs = flowData?.terminalLogs ?? [];

        return hostTerminal?.id ? logs.filter((log) => log.terminal === hostTerminal.id) : logs;
    }, [flowData?.terminalLogs, hostTerminal]);
    const [debouncedSearchValue, setDebouncedSearchValue] = useState('');
    const [commandPolicy, setCommandPolicy] = useState('exact');
    const [followOutput, setFollowOutput] = useState(true);
    const [fontSize, setFontSize] = useState(13);
    const [expanded, setExpanded] = useState(false);

    useEffect(() => {
        if (!expanded) {
            return;
        }

        const escape = (event: KeyboardEvent) => {
            if (event.key === 'Escape') {
                setExpanded(false);
            }
        };

        window.addEventListener('keydown', escape);

        return () => window.removeEventListener('keydown', escape);
    }, [expanded]);

    useEffect(() => {
        const controller = new AbortController();

        setCommandPolicy('exact');

        if (flowId && hostTerminal) {
            void fetch(`/api/v1/flows/${encodeURIComponent(flowId)}`, {
                credentials: 'same-origin',
                signal: controller.signal,
            })
                .then(async (response) => (response.ok ? response.json() : null))
                .then((response: null | { data?: { terminal_command_policy?: string } }) => {
                    if (!controller.signal.aborted) {
                        setCommandPolicy(response?.data?.terminal_command_policy ?? 'exact');
                    }
                })
                .catch(() => {
                    // Never infer unrestricted mode when the authorized API is unavailable.
                });
        }

        return () => controller.abort();
    }, [flowId, hostTerminal]);
    const terminalRef = useRef<null | { findNext: () => void; findPrevious: () => void }>(null);

    const form = useForm<z.infer<typeof searchFormSchema>>({
        defaultValues: {
            filter: {
                subtaskIds: [],
                taskIds: [],
            },
            search: '',
        },
        resolver: zodResolver(searchFormSchema),
    });

    const searchValue = form.watch('search');
    const filter = form.watch('filter');

    const debouncedUpdateSearch = useDebouncedCallback((value: string) => {
        setDebouncedSearchValue(value);
    }, 500);

    useEffect(() => {
        debouncedUpdateSearch(searchValue);

        return () => {
            debouncedUpdateSearch.cancel();
        };
    }, [searchValue, debouncedUpdateSearch]);

    useEffect(() => {
        return () => {
            debouncedUpdateSearch.cancel();
        };
    }, [debouncedUpdateSearch]);

    useEffect(() => {
        form.reset({
            filter: {
                subtaskIds: [],
                taskIds: [],
            },
            search: '',
        });
        setDebouncedSearchValue('');
        debouncedUpdateSearch.cancel();
    }, [flowId, form, debouncedUpdateSearch]);

    const hasActiveFilters = useMemo(() => {
        const hasSearch = !!searchValue.trim();
        const hasTaskFilters = !!(filter?.taskIds?.length || filter?.subtaskIds?.length);

        return hasSearch || hasTaskFilters;
    }, [searchValue, filter]);

    const filteredLogs = useMemo(() => {
        const search = debouncedSearchValue.toLowerCase().trim();

        let filtered = terminalLogs;

        if (!hostTerminal && (filter?.taskIds?.length || filter?.subtaskIds?.length)) {
            const selectedTaskIds = new Set(filter.taskIds ?? []);
            const selectedSubtaskIds = new Set(filter.subtaskIds ?? []);

            filtered = filtered.filter((log) => {
                if (log.taskId && selectedTaskIds.has(log.taskId)) {
                    return true;
                }

                if (log.subtaskId && selectedSubtaskIds.has(log.subtaskId)) {
                    return true;
                }

                return false;
            });
        }

        const texts = filtered.map((log) => log.text);

        // A PTY chunk can contain half an escape sequence or a cursor movement.
        // Search highlights in xterm; never remove bytes from the host stream.
        if (!search || hostTerminal) {
            return texts;
        }

        return texts.filter((text) => text.toLowerCase().includes(search));
    }, [terminalLogs, debouncedSearchValue, filter, hostTerminal]);

    const handleFindNext = () => {
        if (terminalRef.current && debouncedSearchValue.trim()) {
            terminalRef.current.findNext();
        }
    };

    const handleFindPrevious = () => {
        if (terminalRef.current && debouncedSearchValue.trim()) {
            terminalRef.current.findPrevious();
        }
    };

    const handleClearSearch = () => {
        // Clear only the search — form.reset would drop the task/subtask filter too.
        form.setValue('search', '');
        setDebouncedSearchValue('');
        debouncedUpdateSearch.cancel();
    };

    const handleResetFilters = () => {
        form.reset({
            filter: {
                subtaskIds: [],
                taskIds: [],
            },
            search: '',
        });
        setDebouncedSearchValue('');
        debouncedUpdateSearch.cancel();
    };

    const hasSearchValue = !!debouncedSearchValue.trim();
    const hasLogs = filteredLogs.length > 0;

    return (
        <div
            className={cn('flex size-full min-h-0 flex-col gap-3', expanded && 'bg-background fixed inset-0 z-50 p-4')}
        >
            {hostTerminal && (
                <div className="flex flex-wrap items-center gap-2 pr-4">
                    <Badge variant="default">Kali Host Terminal</Badge>
                    {commandPolicy === 'unrestricted' && (
                        <Badge
                            role="status"
                            variant="destructive"
                        >
                            Unrestricted Kali Host Terminal
                        </Badge>
                    )}
                    <span className="text-muted-foreground text-xs">Persistent shell · live PTY output</span>
                    <span
                        aria-label={`Command policy: ${commandPolicy}`}
                        className="font-mono text-xs text-slate-400"
                    >
                        Policy: {commandPolicy}
                    </span>
                    {hostTerminals.length > 1 && (
                        <select
                            aria-label="Host terminal session"
                            className="bg-background rounded border p-1 text-xs"
                            onChange={(event) => setSelectedHostId(event.target.value)}
                            value={hostTerminal.id}
                        >
                            {hostTerminals.map((terminal) => (
                                <option
                                    key={terminal.id}
                                    value={terminal.id}
                                >
                                    {terminal.name || terminal.id}
                                </option>
                            ))}
                        </select>
                    )}
                </div>
            )}
            <div className="bg-background sticky top-0 z-10 pr-4">
                <Form {...form}>
                    <div className="flex gap-2 p-px">
                        <FormField
                            control={form.control}
                            name="search"
                            render={({ field }) => (
                                <FormControl>
                                    <InputGroup className="flex-1">
                                        <InputGroupAddon>
                                            <Search />
                                        </InputGroupAddon>
                                        <InputGroupInput
                                            {...field}
                                            autoComplete="off"
                                            placeholder="Search terminal logs..."
                                            type="text"
                                        />
                                        <InputGroupAddon align="inline-end">
                                            {hasSearchValue && (
                                                <>
                                                    <InputGroupButton
                                                        onClick={handleFindPrevious}
                                                        size="icon-xs"
                                                        title="Previous match"
                                                        type="button"
                                                    >
                                                        <ChevronUp />
                                                    </InputGroupButton>
                                                    <InputGroupButton
                                                        onClick={handleFindNext}
                                                        size="icon-xs"
                                                        title="Next match"
                                                        type="button"
                                                    >
                                                        <ChevronDown />
                                                    </InputGroupButton>
                                                </>
                                            )}
                                            {field.value && (
                                                <InputGroupButton
                                                    aria-label="Clear terminal search"
                                                    onClick={handleClearSearch}
                                                    size="icon-xs"
                                                    title="Clear search"
                                                    type="button"
                                                >
                                                    <X />
                                                </InputGroupButton>
                                            )}
                                        </InputGroupAddon>
                                    </InputGroup>
                                </FormControl>
                            )}
                        />
                        {!hostTerminal && (
                            <FormField
                                control={form.control}
                                name="filter"
                                render={({ field }) => (
                                    <FormControl>
                                        <FlowTasksDropdown
                                            onChange={field.onChange}
                                            value={field.value}
                                        />
                                    </FormControl>
                                )}
                            />
                        )}
                    </div>
                </Form>
            </div>
            <div className={cn('flex min-h-0 flex-1 flex-col', hostTerminal && 'gap-3 pr-4')}>
                {hostTerminal && (
                    <TerminalActivity
                        logs={flowData?.terminalLogs ?? []}
                        tasks={flowData?.tasks ?? []}
                    />
                )}
                <section
                    aria-label={hostTerminal ? 'Kali terminal session' : 'Terminal output'}
                    className={cn(
                        'relative flex min-h-0 flex-1 flex-col overflow-hidden',
                        hostTerminal && 'rounded-xl border border-slate-700/80 bg-[#101218] shadow-lg shadow-black/20',
                        hasActiveFilters && !hasLogs && 'hidden',
                    )}
                >
                    {hostTerminal && (
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-slate-700/60 bg-[#1b1e28] px-3 py-2 font-mono text-xs text-slate-300">
                            <TerminalSquare
                                aria-hidden="true"
                                className="size-4 text-cyan-300"
                            />
                            <span className="min-w-0 flex-1 truncate">
                                {hostTerminal.name || 'Host SSH session'} · Flow {flowId}
                            </span>
                            <span
                                className={hostTerminal.connected ? 'text-emerald-300' : 'text-amber-300'}
                                role="status"
                            >
                                <span aria-hidden="true">● </span>
                                {hostTerminal.connected ? 'Connected' : 'Disconnected'}
                            </span>
                            <Button
                                aria-label="Decrease terminal font size"
                                disabled={fontSize <= 10}
                                onClick={() => setFontSize((size) => size - 1)}
                                size="icon"
                                variant="ghost"
                            >
                                <Minus className="size-4" />
                            </Button>
                            <span>{fontSize}px</span>
                            <Button
                                aria-label="Increase terminal font size"
                                disabled={fontSize >= 24}
                                onClick={() => setFontSize((size) => size + 1)}
                                size="icon"
                                variant="ghost"
                            >
                                <Plus className="size-4" />
                            </Button>
                            <Button
                                aria-pressed={followOutput}
                                onClick={() => setFollowOutput((value) => !value)}
                                size="sm"
                                variant="ghost"
                            >
                                <ArrowDownToLine className="size-4" />
                                {followOutput ? 'Following output' : 'Follow output'}
                            </Button>
                            <Button
                                aria-label={expanded ? 'Restore terminal size' : 'Expand terminal'}
                                onClick={() => setExpanded((value) => !value)}
                                size="icon"
                                variant="ghost"
                            >
                                {expanded ? <Minimize2 className="size-4" /> : <Maximize2 className="size-4" />}
                            </Button>
                        </div>
                    )}
                    <Terminal
                        appearance={hostTerminal ? 'kali' : 'default'}
                        className={cn('w-full grow', hostTerminal && 'm-3 w-auto')}
                        followOutput={followOutput}
                        fontSize={hostTerminal ? fontSize : undefined}
                        key={`${flowId}:${hostTerminal?.id ?? 'logs'}`}
                        logs={filteredLogs}
                        rawStream={!!hostTerminal}
                        ref={terminalRef}
                        searchValue={debouncedSearchValue}
                    />
                    {hostTerminal && !terminalLogs.length && (
                        <p className="pointer-events-none absolute top-14 left-4 font-mono text-xs text-slate-400">
                            {hostTerminal.connected
                                ? 'Waiting for command output…'
                                : 'Host session disconnected. Waiting for reconnect…'}
                        </p>
                    )}
                    {hostTerminal && (
                        <div className="border-t border-slate-700/60 px-3 py-1.5 font-mono text-[11px] text-slate-400">
                            {terminalLogs.length} output chunks · ANSI / UTF-8 · This flow’s shell session · Use the
                            flow controls to stop execution
                        </div>
                    )}
                </section>
                {hostTerminal && (
                    <TerminalLiveEvents
                        key={`${flowId}:${hostTerminal.id}`}
                        logs={terminalLogs}
                    />
                )}
            </div>
            {hasActiveFilters && !hasLogs && (
                <Empty>
                    <EmptyHeader>
                        <EmptyMedia variant="icon">
                            <ListFilter />
                        </EmptyMedia>
                        <EmptyTitle>No terminal logs found</EmptyTitle>
                        <EmptyDescription>Try adjusting your search or filter parameters</EmptyDescription>
                    </EmptyHeader>
                    <EmptyContent>
                        <Button
                            onClick={handleResetFilters}
                            variant="outline"
                        >
                            <X />
                            Reset filters
                        </Button>
                    </EmptyContent>
                </Empty>
            )}
        </div>
    );
}

export default FlowTerminal;
