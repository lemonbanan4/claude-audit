#!/usr/bin/env node
"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.main = main;
const fs = __importStar(require("node:fs"));
const os = __importStar(require("node:os"));
const path = __importStar(require("node:path"));
const scanner_1 = require("./scanner");
const reporter_1 = require("./reporter");
const fix_1 = require("./fix");
const gate_1 = require("./gate");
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
function version() {
    try {
        return JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8')).version;
    }
    catch {
        return '0.0.0';
    }
}
function main(argv) {
    if (argv[0] === 'gate') {
        let stdin = '';
        try {
            stdin = fs.readFileSync(0, 'utf8');
        }
        catch {
            /* empty stdin */
        }
        return (0, gate_1.runGate)(argv.slice(1), stdin, (s) => process.stderr.write(s));
    }
    let target = '.';
    let json = false, fix = false, force = false, noUser = false, noColor = false;
    let failOn = 'CRITICAL';
    let home;
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        switch (a) {
            case '-h':
            case '--help':
                process.stdout.write(HELP);
                return 0;
            case '-v':
            case '--version':
                process.stdout.write(version() + '\n');
                return 0;
            case '--json':
                json = true;
                break;
            case '--fix':
                fix = true;
                break;
            case '--force':
                force = true;
                break;
            case '--no-user':
                noUser = true;
                break;
            case '--no-color':
                noColor = true;
                break;
            case '--home':
                home = argv[++i];
                if (!home)
                    return usage('--home needs a directory');
                break;
            case '--fail-on': {
                const v = (argv[++i] ?? '').toUpperCase();
                if (!['CRITICAL', 'HIGH', 'MEDIUM', 'NEVER'].includes(v))
                    return usage('--fail-on expects critical|high|medium|never');
                failOn = v === 'NEVER' ? 'never' : v;
                break;
            }
            default:
                if (a.startsWith('-'))
                    return usage(`unknown option ${a}`);
                target = a;
        }
    }
    const root = path.resolve(target);
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory())
        return usage(`not a directory: ${root}`);
    const result = (0, scanner_1.scan)({ root, home: noUser ? null : home ?? os.homedir() });
    const report = (0, reporter_1.buildReport)(result, version());
    const color = !json && !noColor && !process.env.NO_COLOR && Boolean(process.stdout.isTTY);
    let fixNote = '';
    if (fix) {
        const h = (0, fix_1.buildHardened)(result);
        const w = (0, fix_1.writeHardened)(root, h, force);
        const rel = path.relative(process.cwd(), w.path) || w.path;
        if (w.written) {
            fixNote = `\nWrote ${rel}\n` + (h.changes.length ? h.changes.map((c) => `  ~ ${c}`).join('\n') + '\n' : '  (no settings changes needed)\n') +
                `Review, then: diff ${path.join(path.dirname(rel), 'settings.json')} ${rel}\n` +
                'MCP and instruction-file findings are not auto-fixed; see remediation steps above.\n';
        }
        else {
            fixNote = `\nNot written: ${rel} ${w.reason}\n`;
        }
        if (json)
            report.fix = { path: w.path, written: w.written, changes: h.changes, reason: w.reason };
    }
    process.stdout.write(json ? (0, reporter_1.renderJson)(report) : (0, reporter_1.renderText)(report, color) + fixNote);
    if (failOn !== 'never') {
        const rank = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };
        if (report.findings.some((f) => rank[f.severity] >= rank[failOn]))
            return 1;
    }
    return 0;
}
function usage(msg) {
    process.stderr.write(`claude-audit: ${msg}\n\n${HELP}`);
    return 2;
}
if (require.main === module)
    process.exitCode = main(process.argv.slice(2));
