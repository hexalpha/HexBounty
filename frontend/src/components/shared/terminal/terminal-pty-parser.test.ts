import { Terminal } from '@xterm/xterm';
import { describe, expect, it } from 'vitest';

describe('xterm raw PTY parser', () => {
    it('interprets split OSC/CSI, colours, and CRLF without displaying escape fragments', async () => {
        const terminal = new Terminal({ cols: 100, rows: 20 });
        const raw =
            '\x1b[?2004h\x1b]0;Kali\x07\x1b[K\x1b[31mRED_TEST\x1b[0m\r\nLINE_1\r\nLINE_2\r\nLIVE_1\r\nLIVE_2\r\nLIVE_3\r\n';

        for (const chunk of raw) {
            await new Promise<void>((resolve) => terminal.write(chunk, resolve));
        }

        const buffer = terminal.buffer.active;
        const lines = Array.from(
            { length: buffer.length },
            (_, index) => buffer.getLine(index)?.translateToString(true) ?? '',
        ).filter(Boolean);
        expect(lines).toEqual(['RED_TEST', 'LINE_1', 'LINE_2', 'LIVE_1', 'LIVE_2', 'LIVE_3']);
        expect(buffer.getLine(0)?.getCell(0)?.getFgColor()).toBe(1);
        terminal.dispose();
    });
});
