import { useEffect, useImperativeHandle, useRef } from 'react';

import { useTheme } from '@/hooks/use-theme';
import { cn } from '@/lib/utils';

import { processLog } from './terminal-sanitizer';
import { useTerminalSearch } from './use-terminal-search';
import { useXterm } from './use-xterm';

interface TerminalProps {
    appearance?: 'default' | 'kali';
    className?: string;
    followOutput?: boolean;
    fontSize?: number;
    logs: string[];
    onData?: (data: string) => void;
    onResize?: (size: { cols: number; rows: number }) => void;
    rawStream?: boolean;
    searchValue?: string;
}

interface TerminalRef {
    findNext: () => void;
    findPrevious: () => void;
}

function Terminal({
    appearance,
    className,
    followOutput = true,
    fontSize,
    logs,
    onData,
    onResize,
    rawStream = false,
    ref,
    searchValue,
}: TerminalProps & { ref?: React.RefObject<null | TerminalRef> }) {
    const { theme } = useTheme();
    const { clear, containerRef, isReady, scrollToBottom, searchAddon, write } = useXterm({
        appearance,
        fontSize,
        onData,
        onResize,
        rawStream,
        theme,
    });
    const { findNext, findPrevious } = useTerminalSearch(
        searchAddon,
        isReady,
        searchValue,
        appearance === 'kali' ? 'dark' : theme,
    );

    const renderedLogsRef = useRef<string[]>([]);
    const followRef = useRef(followOutput);

    useEffect(() => {
        followRef.current = followOutput;

        if (isReady && followOutput) {
            scrollToBottom();
        }
    }, [followOutput, isReady, scrollToBottom]);

    useImperativeHandle(ref, () => ({ findNext, findPrevious }), [findNext, findPrevious]);

    useEffect(() => {
        if (!isReady) {
            return;
        }

        const rendered = renderedLogsRef.current;

        if (logs.length === 0) {
            if (rendered.length > 0) {
                clear();
                renderedLogsRef.current = [];
            }

            return;
        }

        // Append the tail only when the on-screen lines are an exact prefix of
        // the new array. `logs` is also fed filtered subsets (flow-terminal), so
        // a length-only check reappends the tail over stale lines when it shrinks
        // then grows back.
        const isAppend = logs.length >= rendered.length && rendered.every((line, index) => line === logs[index]);

        if (isAppend) {
            const newLogs = logs.slice(rendered.length);

            if (newLogs.length > 0) {
                const batch = rawStream ? newLogs.join('') : newLogs.filter(Boolean).map(processLog).join('\r\n');

                if (batch) {
                    write(rawStream ? batch : batch + '\r\n', () => {
                        if (followRef.current) {
                            scrollToBottom();
                        }
                    });
                }
            }
        } else {
            clear();

            const batch = rawStream ? logs.join('') : logs.filter(Boolean).map(processLog).join('\r\n');

            if (batch) {
                write(rawStream ? batch : batch + '\r\n', () => {
                    if (followRef.current) {
                        scrollToBottom();
                    }
                });
            }
        }

        renderedLogsRef.current = logs;
    }, [logs, isReady, write, clear, scrollToBottom, rawStream]);

    return (
        <div
            className={cn('overflow-hidden', className)}
            ref={containerRef}
            style={{ contain: 'strict' }}
        />
    );
}

export type { TerminalRef };
export default Terminal;
