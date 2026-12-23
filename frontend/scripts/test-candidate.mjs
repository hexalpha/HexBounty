import { spawn } from 'node:child_process';
// Fixed low-concurrency UI validation with a completeness check; no automatic retry.
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
process.umask(0o077);
const root = path.resolve(new URL('..', import.meta.url).pathname);
const expected = [];

async function walk(folder, match) {
    for (const entry of await readdir(folder, { withFileTypes: true })) {
        const full = path.join(folder, entry.name);

        if (entry.isDirectory()) {
            await walk(full, match);
        } else if (entry.isFile() && match(full)) {
            expected.push(full);
        }
    }
}

await walk(path.join(root, 'src'), (file) => /\.(test|spec)\.tsx?$/.test(file));
await walk(path.join(root, 'e2e'), (file) => file.endsWith('.unit.test.ts'));
const directory = await mkdtemp(path.join(os.tmpdir(), 'hexbounty-ui-'));
const report = path.join(directory, 'report.json');
const child = spawn(
    process.execPath,
    [
        path.join(root, 'node_modules/vitest/vitest.mjs'),
        'run',
        '--maxWorkers=2',
        '--reporter=json',
        '--outputFile=' + report,
        ...expected.sort(),
    ],
    { cwd: root, stdio: 'inherit' },
);
const code = await new Promise((resolve) => child.on('exit', (code, signal) => resolve(signal ? 1 : (code ?? 1))));

if (code !== 0) {
    process.stderr.write('Candidate UI suite failed; receipt ' + report + '\n');
    process.exit(code);
}

const result = JSON.parse(await readFile(report, 'utf8'));
const seen = new Set(result.testResults.map((suite) => path.resolve(suite.name)));
const missing = expected.filter((file) => !seen.has(file));

if (missing.length || !result.success || result.numFailedTests) {
    process.stderr.write(
        JSON.stringify({ error: 'Incomplete or failed candidate UI validation', missing, report }) + '\n',
    );
    process.exit(1);
}

process.stdout.write(
    JSON.stringify({
        expectedFiles: expected.length,
        failed: result.numFailedTests,
        files: seen.size,
        manifestComplete: true,
        passed: result.numPassedTests,
        report,
        skipped: result.numPendingTests,
    }) + '\n',
);
