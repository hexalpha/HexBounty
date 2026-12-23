import { describe, expect, it } from 'vitest';

import { createTerminalWriter, writeWithFlowControl } from './use-xterm';

const CHUNK = 64 * 1024;

// A terminal mock that defers each chunk's flow-control callback, so a clear() can
// interleave between chunks — the exact window use-xterm's generation token closes.
const deferredTerminal = () => {
    const writes: string[] = [];
    const pending: Array<() => void> = [];

    return {
        drainNext: () => pending.shift()?.(),
        pendingCount: () => pending.length,
        terminal: {
            write: (chunk: string, callback?: () => void) => {
                writes.push(chunk);

                if (callback) {
                    pending.push(callback);
                }
            },
        } as unknown as Parameters<typeof writeWithFlowControl>[0],
        writes,
    };
};

describe('writeWithFlowControl', () => {
    it('finishes history before appending incoming live output', () => {
        const mock = deferredTerminal();
        const writer = createTerminalWriter(mock.terminal);
        const history = 'h'.repeat(CHUNK * 2 + 17);
        writer.write(history);
        writer.write('\x1b[31');
        writer.write('mLIVE\x1b[0m\r\n');

        while (mock.pendingCount()) {
            mock.drainNext();
        }

        expect(mock.writes.join('')).toBe(history + '\x1b[31mLIVE\x1b[0m\r\n');
    });

    it('drops pending history and live chunks when switching sessions', () => {
        const mock = deferredTerminal();
        const writer = createTerminalWriter(mock.terminal);
        writer.write('old'.repeat(CHUNK));
        writer.write('OLD_PENDING');
        writer.clear();
        mock.writes.length = 0;
        writer.write('NEW_SESSION');

        while (mock.pendingCount()) {
            mock.drainNext();
        }

        expect(mock.writes.join('')).toBe('NEW_SESSION');
    });
    it('stops draining once the write goes stale (a clear cancels in-flight chunks)', () => {
        const mock = deferredTerminal();
        const data = 'a'.repeat(CHUNK * 3 + 100);

        let isStale = false;
        writeWithFlowControl(mock.terminal, data, () => isStale);

        expect(mock.writes.length).toBe(1);
        mock.drainNext();
        expect(mock.writes.length).toBe(2);

        isStale = true;
        const writtenBeforeClear = mock.writes.length;

        while (mock.pendingCount() > 0) {
            mock.drainNext();
        }

        expect(mock.writes.length).toBe(writtenBeforeClear);
    });

    it('drains the whole payload intact when never stale', () => {
        const mock = deferredTerminal();
        const data = 'b'.repeat(CHUNK * 3 + 100);

        writeWithFlowControl(mock.terminal, data, () => false);

        while (mock.pendingCount() > 0) {
            mock.drainNext();
        }

        expect(mock.writes.join('')).toBe(data);
    });
});
