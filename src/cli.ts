#!/usr/bin/env node
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { scan } from './scanner';
import { buildReport, renderJson, renderText } from './reporter';
import { buildHardened, writeHardened } from './fix';
import { runGate } from './gate';
import { Severity } from './types';

const HELP = `claude-audit - audit a repository's Claude Code configuration

Usage:
  claude-audit [path] [options]
  claude-audit gate [--stop [-- <cmd>]]     PreToolUse / Stop hook entry point (reads hook JSON on stdin)

Options:
  --json              machine-readable report on stdout
  --fix               write .claude/settings.hardened.json (never touches existing settings)
  --force             with --fix, overwrite an existing settings.hardened.json
  --fail-on <level>   exit 1 if a finding at or above critical|high|medium exists, or "never" (default: critical)
  --home <dir>        read <dir>/.claude/settings.json as user scope (default: $HOME)
  --no-user           skip user-scope settings
  --no-color          disable ANSI colors
  -v, --version       print version
  -h, --help          print help

Exit codes: 0 ok, 1 findings at/above --fail-on, 2 usage or I/O error.
`;

function version(): string {
  try {
    return JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8')).version;
  } catch {
    return '0.0.0';
  }
}

export function main(argv: string[]): number {
  if (argv[0] === 'gate') {
    let stdin = '';
    try {
      stdin = fs.readFileSync(0, 'utf8');
    } catch {
      /* empty stdin */
    }
    return runGate(argv.slice(1), stdin, (s) => process.stderr.write(s));
  }

  let target = '.';
  let json = false, fix = false, force = false, noUser = false, noColor = false;
  let failOn: Severity | 'never' = 'CRITICAL';
  let home: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    switch (a) {
      case '-h': case '--help': process.stdout.write(HELP); return 0;
      case '-v': case '--version': process.stdout.write(version() + '\n'); return 0;
      case '--json': json = true; break;
      case '--fix': fix = true; break;
      case '--force': force = true; break;
      case '--no-user': noUser = true; break;
      case '--no-color': noColor = true; break;
      case '--home': home = argv[++i]; if (!home) return usage('--home needs a directory'); break;
      case '--fail-on': {
        const v = (argv[++i] ?? '').toUpperCase();
        if (!['CRITICAL', 'HIGH', 'MEDIUM', 'NEVER'].includes(v)) return usage('--fail-on expects critical|high|medium|never');
        failOn = v === 'NEVER' ? 'never' : (v as Severity);
        break;
      }
      default:
        if (a.startsWith('-')) return usage(`unknown option ${a}`);
        target = a;
    }
  }

  const root = path.resolve(target);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) return usage(`not a directory: ${root}`);

  const result = scan({ root, home: noUser ? null : home ?? os.homedir() });
  const report = buildReport(result, version());
  const color = !json && !noColor && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);

  let fixNote = '';
  if (fix) {
    const h = buildHardened(result);
    const w = writeHardened(root, h, force);
    const rel = path.relative(process.cwd(), w.path) || w.path;
    if (w.written) {
      fixNote = `\nWrote ${rel}\n` + (h.changes.length ? h.changes.map((c) => `  ~ ${c}`).join('\n') + '\n' : '  (no settings changes needed)\n') +
        `Review, then: diff ${path.join(path.dirname(rel), 'settings.json')} ${rel}\n` +
        'MCP and instruction-file findings are not auto-fixed; see remediation steps above.\n';
    } else {
      fixNote = `\nNot written: ${rel} ${w.reason}\n`;
    }
    if (json) (report as unknown as Record<string, unknown>).fix = { path: w.path, written: w.written, changes: h.changes, reason: w.reason };
  }

  process.stdout.write(json ? renderJson(report) : renderText(report, color) + fixNote);

  if (failOn !== 'never') {
    const rank: Record<Severity, number> = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };
    if (report.findings.some((f) => rank[f.severity] >= rank[failOn as Severity])) return 1;
  }
  return 0;
}

function usage(msg: string): number {
  process.stderr.write(`claude-audit: ${msg}\n\n${HELP}`);
  return 2;
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));
